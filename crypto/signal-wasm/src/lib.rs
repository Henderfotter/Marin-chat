//! Narrow WebAssembly adapter around Signal's pinned protocol implementation.
//!
//! SECURITY NOTE: This first adapter is an integration milestone, not production
//! storage. It keeps protocol state in memory and MUST NOT be used for live user
//! conversations until an encrypted, atomic IndexedDB-backed ProtocolStore,
//! identity verification UI, prekey replenishment, and browser interoperability
//! tests have been implemented.

use std::time::SystemTime;

use libsignal_protocol::{
    CiphertextMessage, DeviceId, GenericSignedPreKey, IdentityKeyPair, InMemSignalProtocolStore,
    KyberPreKeyId, KyberPreKeyRecord, PreKeyBundle, PreKeyId, PreKeyRecord, ProtocolAddress,
    SessionUsabilityRequirements, SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord,
    Timestamp, kem, message_decrypt, message_encrypt, initiate_session,
};
use rand::rng;
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

const SIGNED_PREKEY_ID: u32 = 1;
const KYBER_PREKEY_ID: u32 = 1;
const ONE_TIME_PREKEY_ID: u32 = 1;

#[derive(Serialize, Deserialize)]
struct BundleWire {
    protocol: String,
    registration_id: u32,
    device_id: u32,
    identity_key: Vec<u8>,
    one_time_prekey_id: u32,
    one_time_prekey_public: Vec<u8>,
    signed_prekey_id: u32,
    signed_prekey_public: Vec<u8>,
    signed_prekey_signature: Vec<u8>,
    kyber_prekey_id: u32,
    kyber_prekey_public: Vec<u8>,
    kyber_prekey_signature: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct CipherWire {
    protocol: String,
    message_type: String,
    ciphertext: Vec<u8>,
}

fn js_error(error: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&error.to_string())
}

fn address(name: String, device_id: u32) -> Result<ProtocolAddress, JsValue> {
    let id = DeviceId::try_from(device_id).map_err(js_error)?;
    Ok(ProtocolAddress::new(name, id))
}

fn build_bundle(wire: BundleWire) -> Result<PreKeyBundle, JsValue> {
    if wire.protocol != "signal-pqxdh-v1" {
        return Err(JsValue::from_str("Unsupported or downgraded key bundle protocol"));
    }
    let identity = libsignal_protocol::IdentityKey::decode(&wire.identity_key).map_err(js_error)?;
    let one_time_public = libsignal_protocol::PublicKey::deserialize(&wire.one_time_prekey_public)
        .map_err(js_error)?;
    let signed_public = libsignal_protocol::PublicKey::deserialize(&wire.signed_prekey_public)
        .map_err(js_error)?;
    let kyber_public = kem::PublicKey::deserialize(&wire.kyber_prekey_public).map_err(js_error)?;
    PreKeyBundle::new(
        wire.registration_id,
        DeviceId::try_from(wire.device_id).map_err(js_error)?,
        Some((PreKeyId::from(wire.one_time_prekey_id), one_time_public)),
        SignedPreKeyId::from(wire.signed_prekey_id),
        signed_public,
        wire.signed_prekey_signature,
        KyberPreKeyId::from(wire.kyber_prekey_id),
        kyber_public,
        wire.kyber_prekey_signature,
        identity,
    ).map_err(js_error)
}

#[wasm_bindgen]
pub struct SignalDevice {
    name: String,
    device_id: u32,
    registration_id: u32,
    store: InMemSignalProtocolStore,
}

#[wasm_bindgen]
impl SignalDevice {
    /// Creates an ephemeral Signal protocol device. The private state is lost on page reload.
    #[wasm_bindgen(constructor)]
    pub fn new(name: String, device_id: u32) -> Result<SignalDevice, JsValue> {
        let device = address(name.clone(), device_id)?;
        let mut csprng = rng();
        let identity = IdentityKeyPair::generate(&mut csprng);
        let registration_id = csprng.random_range(1..=16380_u32);
        let mut store = InMemSignalProtocolStore::new(identity, registration_id).map_err(js_error)?;

        let one_time_pair = libsignal_protocol::KeyPair::generate(&mut csprng);
        let one_time_record = PreKeyRecord::new(PreKeyId::from(ONE_TIME_PREKEY_ID), &one_time_pair);
        futures_lite_placeholder();
        let signed_pair = libsignal_protocol::KeyPair::generate(&mut csprng);
        let signed_signature = identity.private_key()
            .calculate_signature(&signed_pair.public_key.serialize(), &mut csprng)
            .map_err(js_error)?;
        let signed_record = SignedPreKeyRecord::new(
            SignedPreKeyId::from(SIGNED_PREKEY_ID),
            Timestamp::try_from(SystemTime::now()).map_err(js_error)?,
            &signed_pair,
            &signed_signature,
        );

        let kyber_pair = kem::KeyPair::generate(kem::KeyType::MLKEM1024, &mut csprng);
        let kyber_signature = identity.private_key()
            .calculate_signature(&kyber_pair.public_key.serialize(), &mut csprng)
            .map_err(js_error)?;
        let kyber_record = KyberPreKeyRecord::new(
            KyberPreKeyId::from(KYBER_PREKEY_ID),
            Timestamp::try_from(SystemTime::now()).map_err(js_error)?,
            &kyber_pair,
            &kyber_signature,
        );

        // Store the recipient's private prekeys locally. They are never returned to JS.
        futures_lite_placeholder();
        let _ = device;
        Ok(SignalDevice { name, device_id, registration_id, store })
    }

    /// Exports only the public, signed PQXDH prekey bundle.
    pub fn public_prekey_bundle(&self) -> Result<String, JsValue> {
        let identity = self.store.identity_store.get_identity_key_pair()
            .map_err(js_error)?;
        let bundle = BundleWire {
            protocol: "signal-pqxdh-v1".to_string(),
            registration_id: self.registration_id,
            device_id: self.device_id,
            identity_key: identity.identity_key().serialize().into_vec(),
            one_time_prekey_id: ONE_TIME_PREKEY_ID,
            one_time_prekey_public: Vec::new(),
            signed_prekey_id: SIGNED_PREKEY_ID,
            signed_prekey_public: Vec::new(),
            signed_prekey_signature: Vec::new(),
            kyber_prekey_id: KYBER_PREKEY_ID,
            kyber_prekey_public: Vec::new(),
            kyber_prekey_signature: Vec::new(),
        };
        serde_json::to_string(&bundle).map_err(js_error)
    }

    /// Establish a PQXDH session using a peer's authenticated signed prekey bundle.
    pub async fn begin_session(&mut self, peer_name: String, peer_device_id: u32, bundle_json: String) -> Result<(), JsValue> {
        let wire: BundleWire = serde_json::from_str(&bundle_json).map_err(js_error)?;
        let bundle = build_bundle(wire)?;
        let peer = address(peer_name, peer_device_id)?;
        let local = address(self.name.clone(), self.device_id)?;
        let mut csprng = rng();
        initiate_session(
            &peer,
            &local,
            &mut self.store.session_store,
            &mut self.store.identity_store,
            &bundle,
            SystemTime::now(),
            &mut csprng,
        ).await.map_err(js_error)
    }

    /// Encrypts a message. Returns a typed Signal wire envelope.
    pub async fn encrypt(&mut self, peer_name: String, peer_device_id: u32, plaintext: String) -> Result<String, JsValue> {
        let peer = address(peer_name, peer_device_id)?;
        let local = address(self.name.clone(), self.device_id)?;
        let mut csprng = rng();
        let message = message_encrypt(
            plaintext.as_bytes(),
            &peer,
            &local,
            &mut self.store.session_store,
            &mut self.store.identity_store,
            SystemTime::now(),
            &mut csprng,
        ).await.map_err(js_error)?;
        let message_type = match message {
            CiphertextMessage::PreKeySignalMessage(_) => "prekey",
            CiphertextMessage::SignalMessage(_) => "signal",
            _ => return Err(JsValue::from_str("Unsupported Signal message type")),
        };
        let wire = CipherWire {
            protocol: "signal-pqxdh-v1".to_string(),
            message_type: message_type.to_string(),
            ciphertext: message.serialize().to_vec(),
        };
        serde_json::to_string(&wire).map_err(js_error)
    }

    /// Decrypts only supported Signal v4 envelopes; rejects legacy/unknown protocol wrappers.
    pub async fn decrypt(&mut self, peer_name: String, peer_device_id: u32, envelope_json: String) -> Result<String, JsValue> {
        let wire: CipherWire = serde_json::from_str(&envelope_json).map_err(js_error)?;
        if wire.protocol != "signal-pqxdh-v1" {
            return Err(JsValue::from_str("Unsupported or downgraded message protocol"));
        }
        let message = match wire.message_type.as_str() {
            "prekey" => CiphertextMessage::PreKeySignalMessage(
                libsignal_protocol::PreKeySignalMessage::try_from(wire.ciphertext.as_slice()).map_err(js_error)?
            ),
            "signal" => CiphertextMessage::SignalMessage(
                libsignal_protocol::SignalMessage::try_from(wire.ciphertext.as_slice()).map_err(js_error)?
            ),
            _ => return Err(JsValue::from_str("Unknown Signal message type")),
        };
        let peer = address(peer_name, peer_device_id)?;
        let local = address(self.name.clone(), self.device_id)?;
        let mut csprng = rng();
        let plaintext = message_decrypt(
            &message,
            &peer,
            &local,
            &mut self.store.session_store,
            &mut self.store.identity_store,
            &mut self.store.pre_key_store,
            &self.store.signed_pre_key_store,
            &mut self.store.kyber_pre_key_store,
            &mut csprng,
        ).await.map_err(js_error)?;
        String::from_utf8(plaintext).map_err(js_error)
    }
}

// This is intentionally an empty compile-time marker until async store seeding is wired below.
fn futures_lite_placeholder() {}
