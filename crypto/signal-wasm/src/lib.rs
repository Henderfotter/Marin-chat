//! Narrow WebAssembly adapter around Signal's pinned protocol implementation.
//!
//! This is an integration milestone, not production storage. Protocol state is
//! held in memory and is lost on reload. Do not route live chats through it until
//! the IndexedDB-backed stores and browser acceptance tests are complete.

use std::time::SystemTime;

use libsignal_protocol::{
    CiphertextMessage, DeviceId, GenericSignedPreKey, IdentityKeyPair,
    InMemSignalProtocolStore, KyberPreKeyId, KyberPreKeyRecord, PreKeyBundle,
    PreKeyId, PreKeyRecord, PreKeyStore, ProtocolAddress, PublicKey,
    SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore,
    KyberPreKeyStore, Timestamp, kem, message_decrypt, message_encrypt,
    initiate_session,
};
use rand::{rng, Rng};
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

fn validate_bundle_routing(wire: &BundleWire, peer_device_id: u32) -> Result<(), &'static str> {
    if wire.device_id != peer_device_id {
        return Err("Prekey bundle device ID does not match peer address");
    }
    if !(1..=16380).contains(&wire.registration_id) {
        return Err("Invalid Signal registration ID in prekey bundle");
    }
    Ok(())
}

fn build_bundle(wire: BundleWire) -> Result<PreKeyBundle, JsValue> {
    if wire.protocol != "signal-pqxdh-v1" {
        return Err(JsValue::from_str("Unsupported or downgraded key bundle protocol"));
    }
    let identity = libsignal_protocol::IdentityKey::decode(&wire.identity_key).map_err(js_error)?;
    let one_time_public = PublicKey::deserialize(&wire.one_time_prekey_public).map_err(js_error)?;
    let signed_public = PublicKey::deserialize(&wire.signed_prekey_public).map_err(js_error)?;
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
    public_bundle: BundleWire,
}

#[wasm_bindgen]
impl SignalDevice {
    /// Async factory. The private identity and prekey material never leave Rust.
    pub async fn create(name: String, device_id: u32) -> Result<SignalDevice, JsValue> {
        let _ = address(name.clone(), device_id)?;
        let mut csprng = rng();
        let identity = IdentityKeyPair::generate(&mut csprng);
        let registration_id = csprng.random_range(1..=16380_u32);
        let mut store = InMemSignalProtocolStore::new(identity, registration_id).map_err(js_error)?;

        let one_time_pair = libsignal_protocol::KeyPair::generate(&mut csprng);
        let one_time_record = PreKeyRecord::new(PreKeyId::from(ONE_TIME_PREKEY_ID), &one_time_pair);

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

        // Save private prekeys in the local Rust store, never in JS or on the server.
        store.pre_key_store.save_pre_key(PreKeyId::from(ONE_TIME_PREKEY_ID), &one_time_record)
            .await.map_err(js_error)?;
        store.signed_pre_key_store.save_signed_pre_key(SignedPreKeyId::from(SIGNED_PREKEY_ID), &signed_record)
            .await.map_err(js_error)?;
        store.kyber_pre_key_store.save_kyber_pre_key(KyberPreKeyId::from(KYBER_PREKEY_ID), &kyber_record)
            .await.map_err(js_error)?;

        let public_bundle = BundleWire {
            protocol: "signal-pqxdh-v1".to_string(),
            registration_id,
            device_id,
            identity_key: identity.identity_key().serialize().into_vec(),
            one_time_prekey_id: ONE_TIME_PREKEY_ID,
            one_time_prekey_public: one_time_pair.public_key.serialize().into_vec(),
            signed_prekey_id: SIGNED_PREKEY_ID,
            signed_prekey_public: signed_pair.public_key.serialize().into_vec(),
            signed_prekey_signature: signed_signature.into_vec(),
            kyber_prekey_id: KYBER_PREKEY_ID,
            kyber_prekey_public: kyber_pair.public_key.serialize().into_vec(),
            kyber_prekey_signature: kyber_signature.into_vec(),
        };

        Ok(SignalDevice { name, device_id, registration_id, store, public_bundle })
    }

    /// Exports public keys and signatures only; never private key material.
    pub fn public_prekey_bundle(&self) -> Result<String, JsValue> {
        serde_json::to_string(&self.public_bundle).map_err(js_error)
    }

    /// Establish a PQXDH session from a peer's signed prekey bundle.
    pub async fn begin_session(&mut self, peer_name: String, peer_device_id: u32, bundle_json: String) -> Result<(), JsValue> {
        let wire: BundleWire = serde_json::from_str(&bundle_json).map_err(js_error)?;
        // The routing address is supplied separately by the caller. Bind it to the
        // signed bundle metadata so a bundle for another device cannot be installed
        // under this peer address by an accidental/malicious caller mismatch.
        validate_bundle_routing(&wire, peer_device_id).map_err(JsValue::from_str)?;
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

    /// Encrypts a message using Signal's current ratcheting implementation.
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
        let message_type = match &message {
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

    /// Decrypts typed Signal envelopes; rejects unknown protocol wrappers.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bundle_routed_to_a_different_device_id() {
        let wire = BundleWire {
            protocol: "signal-pqxdh-v1".into(),
            registration_id: 1,
            device_id: 1,
            identity_key: vec![],
            one_time_prekey_id: 1,
            one_time_prekey_public: vec![],
            signed_prekey_id: 1,
            signed_prekey_public: vec![],
            signed_prekey_signature: vec![],
            kyber_prekey_id: 1,
            kyber_prekey_public: vec![],
            kyber_prekey_signature: vec![],
        };
        assert_eq!(
            validate_bundle_routing(&wire, 2),
            Err("Prekey bundle device ID does not match peer address")
        );
    }

    #[test]
    fn rejects_invalid_registration_id_before_bundle_decode() {
        let wire = BundleWire {
            protocol: "signal-pqxdh-v1".into(),
            registration_id: 0,
            device_id: 1,
            identity_key: vec![],
            one_time_prekey_id: 1,
            one_time_prekey_public: vec![],
            signed_prekey_id: 1,
            signed_prekey_public: vec![],
            signed_prekey_signature: vec![],
            kyber_prekey_id: 1,
            kyber_prekey_public: vec![],
            kyber_prekey_signature: vec![],
        };
        assert_eq!(
            validate_bundle_routing(&wire, 1),
            Err("Invalid Signal registration ID in prekey bundle")
        );
    }

    #[test]
    fn two_devices_complete_pqxdh_and_ratchet_roundtrip() {
        futures::executor::block_on(async {
            let mut alice = SignalDevice::create("04899A85-4C9E-44CC-8428-A02AB69335F1".into(), 1).await.unwrap();
            let mut bob = SignalDevice::create("04899A85-4C9E-44CC-8428-A02AB69335F2".into(), 1).await.unwrap();

            let bob_bundle = bob.public_prekey_bundle().unwrap();
            alice.begin_session("04899A85-4C9E-44CC-8428-A02AB69335F2".into(), 1, bob_bundle).await.unwrap();

            let first = alice.encrypt("04899A85-4C9E-44CC-8428-A02AB69335F2".into(), 1, "hello from alice".into()).await.unwrap();
            let received = bob.decrypt("04899A85-4C9E-44CC-8428-A02AB69335F1".into(), 1, first).await.unwrap();
            assert_eq!(received, "hello from alice");

            let reply = bob.encrypt("04899A85-4C9E-44CC-8428-A02AB69335F1".into(), 1, "hello from bob".into()).await.unwrap();
            let received = alice.decrypt("04899A85-4C9E-44CC-8428-A02AB69335F2".into(), 1, reply).await.unwrap();
            assert_eq!(received, "hello from bob");
        });
    }
}
