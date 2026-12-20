//! JSON request in, MsgShieldedTransfer JSON out. The request carries SECRETS (sk, rand): read it from
//! stdin, never from the command line, and do not log it. No type here derives Debug on purpose.
use av_shield::hash::{Digest, NoteRand, SecretKey, ZERO_DIGEST};
use av_shield::model::{build_statement, InputNote, OutputNote, Witness};
use av_shield::proof::{prove_transfer, verify_bytes, Verdict};
use av_shield::statement::*;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bech32::Hrp;
use serde::{Deserialize, Serialize};

use crate::binding::{compute_binding, limbs_from_binding, BindingFields};

/// Must equal x/shield/note.CiphertextBytes in Go (ML-KEM-768 ct 1088 + 256 + 16 tag). The prover refuses to
/// build a message the chain would reject.
pub const CIPHERTEXT_BYTES: usize = 1360;
pub const TYPE_URL: &str = "/lucidchain.shield.v1.MsgShieldedTransfer";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputReq {
    pub real: bool,
    pub sk: SecretKey,
    pub rho: Digest,
    pub value: u64,
    pub rand: NoteRand,
    #[serde(default)]
    pub index: u64,
    /// 32 siblings, level 0 first. Omit for a dummy.
    #[serde(default)]
    pub path: Vec<Digest>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputReq {
    pub pk: Digest,
    pub value: u64,
    pub rand: NoteRand,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub chain_id: String,
    /// bech32 human-readable part of this chain's accounts ("cosmos" on your chain).
    pub address_prefix: String,
    pub denom: String,
    pub asset_id: u32,
    pub submitter: String,
    /// Required exactly when v_pub_out > 0.
    #[serde(default)]
    pub recipient: String,
    pub anchor: Digest,
    pub v_pub_in: u64,
    pub v_pub_out: u64,
    pub fee: u64,
    pub inputs: Vec<InputReq>,
    pub outputs: Vec<OutputReq>,
    /// Finished note ciphertexts, base64, in output order. They are bound into the proof, so they must be
    /// final before proving.
    pub ciphertexts: Vec<String>,
}

/// JSON of cosmos MsgShieldedTransfer (bytes as base64, uint64 as strings).
#[derive(Serialize)]
pub struct Message {
    #[serde(rename = "@type")]
    pub type_url: &'static str,
    pub submitter: String,
    pub denom: String,
    pub recipient: String,
    pub anchor: String,
    pub nullifiers: Vec<String>,
    pub cm_out: Vec<String>,
    pub v_pub_in: String,
    pub v_pub_out: String,
    pub fee: String,
    pub ciphertexts: Vec<String>,
    pub proof: String,
}

#[derive(Serialize)]
pub struct Output {
    pub message: Message,
    pub vk_id: String,
    pub binding: String,
}

fn digest_b64(d: &Digest) -> String {
    let mut b = Vec::with_capacity(32);
    for x in d {
        b.extend_from_slice(&x.to_le_bytes());
    }
    B64.encode(b)
}

fn decode_addr(s: &str, prefix: &str, what: &str) -> Result<Vec<u8>, String> {
    let (hrp, data) = bech32::decode(s).map_err(|e| format!("{what}: {e}"))?;
    if hrp != Hrp::parse(prefix).map_err(|e| format!("address_prefix: {e}"))? {
        return Err(format!("{what}: wrong address prefix {hrp}"));
    }
    Ok(data)
}

pub fn prove_request(req: &Request, entropy: &[u8; 64]) -> Result<Output, String> {
    if req.inputs.len() != N_IN || req.outputs.len() != N_OUT || req.ciphertexts.len() != N_OUT {
        return Err(format!("need {N_IN} inputs, {N_OUT} outputs and {N_OUT} ciphertexts"));
    }
    if (req.v_pub_out == 0) != req.recipient.is_empty() {
        return Err("recipient must be set exactly when v_pub_out is nonzero".into());
    }
    let submitter = decode_addr(&req.submitter, &req.address_prefix, "submitter")?;
    let recipient = if req.recipient.is_empty() {
        Vec::new()
    } else {
        decode_addr(&req.recipient, &req.address_prefix, "recipient")?
    };
    let mut cts = Vec::new();
    for (i, c) in req.ciphertexts.iter().enumerate() {
        let b = B64.decode(c).map_err(|e| format!("ciphertext {i}: {e}"))?;
        if b.len() != CIPHERTEXT_BYTES {
            return Err(format!("ciphertext {i} is {} bytes, must be exactly {CIPHERTEXT_BYTES}", b.len()));
        }
        cts.push(b);
    }

    let vk = av_shield::config::vk_id();
    let binding = compute_binding(&BindingFields {
        chain_id: &req.chain_id,
        vk_id: &vk,
        denom: &req.denom,
        submitter: &submitter,
        recipient: &recipient,
        ciphertexts: &cts,
    });

    let mut inputs = Vec::new();
    for (i, n) in req.inputs.iter().enumerate() {
        let path: [Digest; TREE_DEPTH] = if n.real {
            n.path.clone().try_into().map_err(|_| format!("input {i}: a real input needs a {TREE_DEPTH}-step path"))?
        } else {
            [ZERO_DIGEST; TREE_DEPTH]
        };
        inputs.push(InputNote {
            sk: n.sk,
            rho: n.rho,
            value: n.value,
            rand: n.rand,
            real: n.real,
            index: if n.real { n.index } else { 0 },
            path,
        });
    }
    let outputs: Vec<OutputNote> =
        req.outputs.iter().map(|o| OutputNote { pk: o.pk, value: o.value, rand: o.rand }).collect();
    let w = Witness {
        inputs: inputs.try_into().map_err(|_| "inputs".to_string())?,
        outputs: outputs.try_into().map_err(|_| "outputs".to_string())?,
    };

    let st = build_statement(
        limbs_from_binding(&binding),
        req.asset_id,
        req.anchor,
        req.v_pub_in,
        req.v_pub_out,
        req.fee,
        &w,
    );
    let proof = prove_transfer(&st, &w, entropy).map_err(|e| format!("{e:?}"))?;
    // Never hand out a proof the verifier would not accept.
    if verify_bytes(&st.to_values(), &proof) != Verdict::Valid {
        return Err("internal error: the fresh proof does not verify".into());
    }

    Ok(Output {
        vk_id: hex::encode(vk),
        binding: hex::encode(binding),
        message: Message {
            type_url: TYPE_URL,
            submitter: req.submitter.clone(),
            denom: req.denom.clone(),
            recipient: req.recipient.clone(),
            anchor: digest_b64(&st.anchor),
            nullifiers: st.nullifiers.iter().map(digest_b64).collect(),
            cm_out: st.cm_out.iter().map(digest_b64).collect(),
            v_pub_in: st.v_pub_in.to_string(),
            v_pub_out: st.v_pub_out.to_string(),
            fee: st.fee.to_string(),
            ciphertexts: req.ciphertexts.clone(),
            proof: B64.encode(proof),
        },
    })
}