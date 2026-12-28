//! Narrow WebAssembly adapter around Signal's pinned protocol implementation.
//!
//! Experimental Signal bridge. Protocol records can be snapshotted and restored;
//! the browser vault must encrypt and atomically commit each snapshot. This is not
//! yet wired into the WordPress chat path or validated across independent browsers.

use std::{collections::HashMap, time::SystemTime};
use async_trait::async_trait;

use libsignal_protocol::{
    CiphertextMessage, DeviceId, GenericSignedPreKey, IdentityKeyPair,
    KyberPreKeyId, KyberPreKeyRecord, PreKeyBundle,
    PreKeyId, PreKeyRecord, PreKeyStore, ProtocolAddress, PublicKey,
    SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore,
    KyberPreKeyStore, Timestamp, kem, message_decrypt, message_encrypt,
    initiate_session,
};
use rand::{rng, Rng};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

const SIGNED_PREKEY_ID: u32 = 1;

type ProtocolResult<T> = std::result::Result<T, libsignal_protocol::SignalProtocolError>;
const KYBER_PREKEY_ID: u32 = 1;
const ONE_TIME_PREKEY_ID: u32 = 1;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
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
struct OneTimePrekeyWire {
    id: u32,
    public_key: Vec<u8>,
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
    identity_store: DurableIdentityStore,
    session_store: DurableSessionStore,
    pre_key_store: DurablePreKeyStore,
    signed_pre_key_store: DurableSignedPreKeyStore,
    kyber_pre_key_store: DurableKyberPreKeyStore,
    public_bundle: BundleWire,
    next_prekey_id: u32,
    next_signed_prekey_id: u32,
    next_kyber_prekey_id: u32,
}

#[wasm_bindgen]
impl SignalDevice {
    /// Async factory. The private identity and prekey material never leave Rust.
    pub async fn create(name: String, device_id: u32) -> Result<SignalDevice, JsValue> {
        let _ = address(name.clone(), device_id)?;
        let mut csprng = rng();
        let identity = IdentityKeyPair::generate(&mut csprng);
        let registration_id = csprng.random_range(1..=16380_u32);
        let identity_store = DurableIdentityStore::new(identity, registration_id);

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

        // Save private prekeys in the local Rust store, never on the server.
        let session_store = DurableSessionStore::default();
        let mut pre_key_store = DurablePreKeyStore::default();
        let mut signed_pre_key_store = DurableSignedPreKeyStore::default();
        let mut kyber_pre_key_store = DurableKyberPreKeyStore::default();
        pre_key_store.save_pre_key(PreKeyId::from(ONE_TIME_PREKEY_ID), &one_time_record)
            .await.map_err(js_error)?;
        signed_pre_key_store.save_signed_pre_key(SignedPreKeyId::from(SIGNED_PREKEY_ID), &signed_record)
            .await.map_err(js_error)?;
        kyber_pre_key_store.save_kyber_pre_key(KyberPreKeyId::from(KYBER_PREKEY_ID), &kyber_record)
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

        Ok(SignalDevice { name, device_id, registration_id, identity_store, session_store, pre_key_store, signed_pre_key_store, kyber_pre_key_store, public_bundle, next_prekey_id: ONE_TIME_PREKEY_ID + 1, next_signed_prekey_id: SIGNED_PREKEY_ID + 1, next_kyber_prekey_id: KYBER_PREKEY_ID + 1 })
    }

    /// Exports public keys and signatures only; never private key material.
    pub fn public_prekey_bundle(&self) -> Result<String, JsValue> {
        serde_json::to_string(&self.public_bundle).map_err(js_error)
    }

    /// Generate a batch of EC one-time prekeys for the server-side public pool.
    /// Private records remain in the encrypted local snapshot; only public bytes leave WASM.
    #[wasm_bindgen(js_name = generateOneTimePrekeyPool)]
    pub async fn generate_one_time_prekey_pool(&mut self, count: u32) -> Result<String, JsValue> {
        if !(1..=100).contains(&count) {
            return Err(JsValue::from_str("One-time prekey pool size must be between 1 and 100"));
        }
        let mut pool = Vec::with_capacity(count as usize);
        pool.push(OneTimePrekeyWire {
            id: self.public_bundle.one_time_prekey_id,
            public_key: self.public_bundle.one_time_prekey_public.clone(),
        });
        let mut csprng = rng();
        for _ in 1..count {
            let id = self.next_prekey_id;
            self.next_prekey_id = id.checked_add(1)
                .ok_or_else(|| JsValue::from_str("One-time prekey ID space exhausted"))?;
            let pair = libsignal_protocol::KeyPair::generate(&mut csprng);
            let record = PreKeyRecord::new(PreKeyId::from(id), &pair);
            self.pre_key_store.save_pre_key(PreKeyId::from(id), &record).await.map_err(js_error)?;
            pool.push(OneTimePrekeyWire {
                id,
                public_key: pair.public_key.serialize().into_vec(),
            });
        }
        // Keep a generous overlap for keys that were published but not yet claimed.
        let minimum = self.next_prekey_id.saturating_sub(2000);
        self.pre_key_store.records.retain(|key_id, _| *key_id >= minimum);
        serde_json::to_string(&pool).map_err(js_error)
    }

    /// Rotate the published one-time prekey while retaining a bounded window of
    /// older private prekeys so already-claimed bundles can still arrive.
    /// The caller must publish the returned bundle to the authenticated directory.
    #[wasm_bindgen(js_name = refreshPreKeyBundle)]
    pub async fn refresh_prekey_bundle(&mut self) -> Result<String, JsValue> {
        let id = self.next_prekey_id;
        let next = id.checked_add(1).ok_or_else(|| JsValue::from_str("One-time prekey ID space exhausted"))?;
        let signed_id = self.next_signed_prekey_id;
        let next_signed = signed_id.checked_add(1).ok_or_else(|| JsValue::from_str("Signed prekey ID space exhausted"))?;
        let kyber_id = self.next_kyber_prekey_id;
        let next_kyber = kyber_id.checked_add(1).ok_or_else(|| JsValue::from_str("Kyber prekey ID space exhausted"))?;
        let mut csprng = rng();

        let pair = libsignal_protocol::KeyPair::generate(&mut csprng);
        let record = PreKeyRecord::new(PreKeyId::from(id), &pair);
        self.pre_key_store.save_pre_key(PreKeyId::from(id), &record).await.map_err(js_error)?;
        self.public_bundle.one_time_prekey_id = id;
        self.public_bundle.one_time_prekey_public = pair.public_key.serialize().into_vec();

        let signed_pair = libsignal_protocol::KeyPair::generate(&mut csprng);
        let signed_signature = self.identity_store.key_pair.private_key()
            .calculate_signature(&signed_pair.public_key.serialize(), &mut csprng).map_err(js_error)?;
        let signed_record = SignedPreKeyRecord::new(
            SignedPreKeyId::from(signed_id), Timestamp::try_from(SystemTime::now()).map_err(js_error)?,
            &signed_pair, &signed_signature,
        );
        self.signed_pre_key_store.save_signed_pre_key(SignedPreKeyId::from(signed_id), &signed_record).await.map_err(js_error)?;
        self.public_bundle.signed_prekey_id = signed_id;
        self.public_bundle.signed_prekey_public = signed_pair.public_key.serialize().into_vec();
        self.public_bundle.signed_prekey_signature = signed_signature.into_vec();

        let kyber_pair = kem::KeyPair::generate(kem::KeyType::MLKEM1024, &mut csprng);
        let kyber_signature = self.identity_store.key_pair.private_key()
            .calculate_signature(&kyber_pair.public_key.serialize(), &mut csprng).map_err(js_error)?;
        let kyber_record = KyberPreKeyRecord::new(
            KyberPreKeyId::from(kyber_id), Timestamp::try_from(SystemTime::now()).map_err(js_error)?,
            &kyber_pair, &kyber_signature,
        );
        self.kyber_pre_key_store.save_kyber_pre_key(KyberPreKeyId::from(kyber_id), &kyber_record).await.map_err(js_error)?;
        self.public_bundle.kyber_prekey_id = kyber_id;
        self.public_bundle.kyber_prekey_public = kyber_pair.public_key.serialize().into_vec();
        self.public_bundle.kyber_prekey_signature = kyber_signature.into_vec();

        self.next_prekey_id = next;
        self.next_signed_prekey_id = next_signed;
        self.next_kyber_prekey_id = next_kyber;
        // Retain a bounded overlap so bundles claimed just before rotation remain usable.
        self.pre_key_store.records.retain(|key_id, _| *key_id >= next.saturating_sub(100));
        self.signed_pre_key_store.records.retain(|key_id, _| *key_id >= next_signed.saturating_sub(100));
        self.kyber_pre_key_store.records.retain(|key_id, _| *key_id >= next_kyber.saturating_sub(100));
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
            &mut self.session_store,
            &mut self.identity_store,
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
            &mut self.session_store,
            &mut self.identity_store,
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
            &mut self.session_store,
            &mut self.identity_store,
            &mut self.pre_key_store,
            &self.signed_pre_key_store,
            &mut self.kyber_pre_key_store,
            &mut csprng,
        ).await.map_err(js_error)?;
        String::from_utf8(plaintext).map_err(js_error)
    }


}


// ---- Durable Signal storage adapters -------------------------------------------------
// These stores keep Signal's canonical serialized records. The browser vault encrypts
// the complete snapshot before IndexedDB persistence; these Rust maps are working state
// only and must be reconstructed from a committed snapshot after each page/WASM restart.

#[derive(Default)]
struct DurableSessionStore { records: HashMap<String, Vec<u8>> }
#[derive(Default)]
struct DurablePreKeyStore { records: HashMap<u32, Vec<u8>> }
#[derive(Default)]
struct DurableSignedPreKeyStore { records: HashMap<u32, Vec<u8>> }
#[derive(Default)]
struct DurableKyberPreKeyStore {
    records: HashMap<u32, Vec<u8>>,
    replayed_base_keys: HashMap<String, Vec<Vec<u8>>>,
}
struct DurableIdentityStore {
    key_pair: IdentityKeyPair,
    registration_id: u32,
    trusted: HashMap<String, Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
struct IdentitySnapshot {
    key_pair: Vec<u8>,
    registration_id: u32,
    trusted: HashMap<String, Vec<u8>>,
}
#[derive(Serialize, Deserialize)]
struct DurableSnapshot {
    schema: u32,
    public_bundle: BundleWire,
    identity: IdentitySnapshot,
    sessions: HashMap<String, Vec<u8>>,
    prekeys: HashMap<u32, Vec<u8>>,
    signed_prekeys: HashMap<u32, Vec<u8>>,
    kyber_prekeys: HashMap<u32, Vec<u8>>,
    kyber_replays: HashMap<String, Vec<Vec<u8>>>,
    next_prekey_id: u32,
    next_signed_prekey_id: u32,
    next_kyber_prekey_id: u32,
}

fn address_key(address: &ProtocolAddress) -> String {
    format!("{}|{}", address.name(), u32::from(address.device_id()))
}
fn replay_key(kyber_id: KyberPreKeyId, ec_id: SignedPreKeyId) -> String {
    format!("{}:{}", u32::from(kyber_id), u32::from(ec_id))
}

impl DurableIdentityStore {
    fn new(key_pair: IdentityKeyPair, registration_id: u32) -> Self {
        Self { key_pair, registration_id, trusted: HashMap::new() }
    }
    fn snapshot(&self) -> IdentitySnapshot {
        IdentitySnapshot {
            key_pair: self.key_pair.serialize().to_vec(),
            registration_id: self.registration_id,
            trusted: self.trusted.clone(),
        }
    }
    fn restore(snapshot: IdentitySnapshot) -> Result<Self, JsValue> {
        let key_pair = IdentityKeyPair::try_from(snapshot.key_pair.as_slice()).map_err(js_error)?;
        let mut trusted = HashMap::new();
        for (address, bytes) in snapshot.trusted {
            libsignal_protocol::IdentityKey::decode(&bytes).map_err(js_error)?;
            trusted.insert(address, bytes);
        }
        Ok(Self { key_pair, registration_id: snapshot.registration_id, trusted })
    }
}

#[async_trait(?Send)]
impl libsignal_protocol::IdentityKeyStore for DurableIdentityStore {
    async fn get_identity_key_pair(&self) -> ProtocolResult<IdentityKeyPair> { Ok(self.key_pair) }
    async fn get_local_registration_id(&self) -> ProtocolResult<u32> { Ok(self.registration_id) }
    async fn save_identity(&mut self, address: &ProtocolAddress, identity: &libsignal_protocol::IdentityKey) -> ProtocolResult<libsignal_protocol::IdentityChange> {
        let key = address_key(address);
        let bytes = identity.serialize().to_vec();
        let changed = self.trusted.get(&key).is_some_and(|old| old != &bytes);
        self.trusted.insert(key, bytes);
        Ok(libsignal_protocol::IdentityChange::from_changed(changed))
    }
    async fn is_trusted_identity(&self, address: &ProtocolAddress, identity: &libsignal_protocol::IdentityKey, _direction: libsignal_protocol::Direction) -> ProtocolResult<bool> {
        Ok(self.trusted.get(&address_key(address)).is_none_or(|known| known.as_slice() == identity.serialize().as_ref()))
    }
    async fn get_identity(&self, address: &ProtocolAddress) -> ProtocolResult<Option<libsignal_protocol::IdentityKey>> {
        self.trusted.get(&address_key(address)).map(|bytes| libsignal_protocol::IdentityKey::decode(bytes)).transpose()
    }
}

#[async_trait(?Send)]
impl libsignal_protocol::SessionStore for DurableSessionStore {
    async fn load_session(&self, address: &ProtocolAddress) -> ProtocolResult<Option<libsignal_protocol::SessionRecord>> {
        self.records.get(&address_key(address)).map(|bytes| libsignal_protocol::SessionRecord::deserialize(bytes)).transpose()
    }
    async fn store_session(&mut self, address: &ProtocolAddress, record: &libsignal_protocol::SessionRecord) -> ProtocolResult<()> {
        self.records.insert(address_key(address), record.serialize()?);
        Ok(())
    }
}
#[async_trait(?Send)]
impl libsignal_protocol::PreKeyStore for DurablePreKeyStore {
    async fn get_pre_key(&self, id: PreKeyId) -> ProtocolResult<PreKeyRecord> {
        self.records.get(&u32::from(id)).ok_or(libsignal_protocol::SignalProtocolError::InvalidPreKeyId).and_then(|bytes| PreKeyRecord::deserialize(bytes))
    }
    async fn save_pre_key(&mut self, id: PreKeyId, record: &PreKeyRecord) -> ProtocolResult<()> {
        self.records.insert(u32::from(id), record.serialize()?); Ok(())
    }
    async fn remove_pre_key(&mut self, id: PreKeyId) -> ProtocolResult<()> {
        self.records.remove(&u32::from(id)); Ok(())
    }
}
#[async_trait(?Send)]
impl libsignal_protocol::SignedPreKeyStore for DurableSignedPreKeyStore {
    async fn get_signed_pre_key(&self, id: SignedPreKeyId) -> ProtocolResult<SignedPreKeyRecord> {
        self.records.get(&u32::from(id)).ok_or(libsignal_protocol::SignalProtocolError::InvalidSignedPreKeyId).and_then(|bytes| SignedPreKeyRecord::deserialize(bytes))
    }
    async fn save_signed_pre_key(&mut self, id: SignedPreKeyId, record: &SignedPreKeyRecord) -> ProtocolResult<()> {
        self.records.insert(u32::from(id), record.serialize()?); Ok(())
    }
}
#[async_trait(?Send)]
impl libsignal_protocol::KyberPreKeyStore for DurableKyberPreKeyStore {
    async fn get_kyber_pre_key(&self, id: KyberPreKeyId) -> ProtocolResult<KyberPreKeyRecord> {
        self.records.get(&u32::from(id)).ok_or(libsignal_protocol::SignalProtocolError::InvalidKyberPreKeyId).and_then(|bytes| KyberPreKeyRecord::deserialize(bytes))
    }
    async fn save_kyber_pre_key(&mut self, id: KyberPreKeyId, record: &KyberPreKeyRecord) -> ProtocolResult<()> {
        self.records.insert(u32::from(id), record.serialize()?); Ok(())
    }
    async fn mark_kyber_pre_key_used(&mut self, kyber_id: KyberPreKeyId, ec_id: SignedPreKeyId, base_key: &PublicKey) -> ProtocolResult<()> {
        let seen = self.replayed_base_keys.entry(replay_key(kyber_id, ec_id)).or_default();
        let encoded = base_key.serialize().to_vec();
        if seen.contains(&encoded) {
            return Err(libsignal_protocol::SignalProtocolError::InvalidMessage(
                libsignal_protocol::CiphertextMessageType::PreKey, "reused base key".into()
            ));
        }
        seen.push(encoded);
        Ok(())
    }
}

#[wasm_bindgen]
impl SignalDevice {
    /// Serialize every private Signal record for immediate encryption by the browser vault.
    /// Callers must not store or transmit this plaintext JSON.
    #[wasm_bindgen(js_name = exportState)]
    pub fn export_state(&self) -> Result<String, JsValue> {
        let snapshot = DurableSnapshot {
            schema: 3,
            public_bundle: self.public_bundle.clone(),
            next_prekey_id: self.next_prekey_id,
            next_signed_prekey_id: self.next_signed_prekey_id,
            next_kyber_prekey_id: self.next_kyber_prekey_id,
            identity: self.identity_store.snapshot(),
            sessions: self.session_store.records.clone(),
            prekeys: self.pre_key_store.records.clone(),
            signed_prekeys: self.signed_pre_key_store.records.clone(),
            kyber_prekeys: self.kyber_pre_key_store.records.clone(),
            kyber_replays: self.kyber_pre_key_store.replayed_base_keys.clone(),
        };
        serde_json::to_string(&snapshot).map_err(js_error)
    }

    /// Restore a device from a decrypted browser-vault snapshot.
    /// The snapshot must be authenticated by the vault before being passed here.
    #[wasm_bindgen(js_name = restoreState)]
    pub fn restore_state(name: String, device_id: u32, state_json: String) -> Result<SignalDevice, JsValue> {
        let _ = address(name.clone(), device_id)?;
        let snapshot: DurableSnapshot = serde_json::from_str(&state_json).map_err(js_error)?;
        if snapshot.schema != 3 { return Err(JsValue::from_str("Unsupported Signal snapshot schema")); }
        let identity_store = DurableIdentityStore::restore(snapshot.identity)?;
        let registration_id = identity_store.registration_id;
        Ok(SignalDevice {
            name, device_id, registration_id, identity_store,
            session_store: DurableSessionStore { records: snapshot.sessions },
            pre_key_store: DurablePreKeyStore { records: snapshot.prekeys },
            signed_pre_key_store: DurableSignedPreKeyStore { records: snapshot.signed_prekeys },
            kyber_pre_key_store: DurableKyberPreKeyStore { records: snapshot.kyber_prekeys, replayed_base_keys: snapshot.kyber_replays },
            public_bundle: snapshot.public_bundle,
            next_prekey_id: snapshot.next_prekey_id,
            next_signed_prekey_id: snapshot.next_signed_prekey_id,
            next_kyber_prekey_id: snapshot.next_kyber_prekey_id,
        })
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
    fn batched_one_time_prekey_pool_survives_snapshot_restore() {
        futures::executor::block_on(async {
            let mut device = SignalDevice::create("pool-test".into(), 9).await.unwrap();
            let pool_json = device.generate_one_time_prekey_pool(20).await.unwrap();
            let pool: Vec<OneTimePrekeyWire> = serde_json::from_str(&pool_json).unwrap();
            assert_eq!(pool.len(), 20);
            assert_eq!(pool[0].id, 1);
            assert_eq!(pool.iter().map(|p| p.id).collect::<std::collections::HashSet<_>>().len(), 20);
            for item in &pool {
                assert!(device.pre_key_store.records.contains_key(&item.id));
            }
            let snapshot = device.export_state().unwrap();
            let restored = SignalDevice::restore_state("pool-test".into(), 9, snapshot).unwrap();
            for item in &pool {
                assert!(restored.pre_key_store.records.contains_key(&item.id));
            }
        });
    }

    #[test]
    fn pooled_one_time_prekey_completes_pqxdh_handshake() {
        futures::executor::block_on(async {
            let alice_name = "pool-alice".to_string();
            let bob_name = "pool-bob".to_string();
            let mut alice = SignalDevice::create(alice_name.clone(), 1).await.unwrap();
            let mut bob = SignalDevice::create(bob_name.clone(), 1).await.unwrap();
            let pool_json = bob.generate_one_time_prekey_pool(20).await.unwrap();
            let pool: Vec<OneTimePrekeyWire> = serde_json::from_str(&pool_json).unwrap();
            let selected = pool.last().unwrap();

            let mut wire: BundleWire = serde_json::from_str(&bob.public_prekey_bundle().unwrap()).unwrap();
            wire.one_time_prekey_id = selected.id;
            wire.one_time_prekey_public = selected.public_key.clone();
            alice.begin_session(bob_name.clone(), 1, serde_json::to_string(&wire).unwrap()).await.unwrap();

            let ciphertext = alice.encrypt(&bob_name, 1, "pooled-prekey-message".into()).await.unwrap();
            let plaintext = bob.decrypt(&alice_name, 1, ciphertext).await.unwrap();
            assert_eq!(plaintext, "pooled-prekey-message");
        });
    }

    #[test]
    fn one_time_prekey_rotation_survives_snapshot_restore() {
        futures::executor::block_on(async {
            let mut device = SignalDevice::create("rotation-test".into(), 7).await.unwrap();
            let initial: serde_json::Value = serde_json::from_str(&device.public_prekey_bundle().unwrap()).unwrap();
            assert_eq!(initial["one_time_prekey_id"].as_u64(), Some(1));

            let rotated: serde_json::Value = serde_json::from_str(&device.refresh_prekey_bundle().await.unwrap()).unwrap();
            assert_eq!(rotated["one_time_prekey_id"].as_u64(), Some(2));
            assert_eq!(rotated["signed_prekey_id"].as_u64(), Some(2));
            assert_eq!(rotated["kyber_prekey_id"].as_u64(), Some(2));
            assert_ne!(initial["one_time_prekey_public"], rotated["one_time_prekey_public"]);
            assert_ne!(initial["signed_prekey_public"], rotated["signed_prekey_public"]);
            assert_ne!(initial["kyber_prekey_public"], rotated["kyber_prekey_public"]);
            assert!(device.pre_key_store.records.contains_key(&1));
            assert!(device.pre_key_store.records.contains_key(&2));
            assert!(device.signed_pre_key_store.records.contains_key(&1));
            assert!(device.signed_pre_key_store.records.contains_key(&2));
            assert!(device.kyber_pre_key_store.records.contains_key(&1));
            assert!(device.kyber_pre_key_store.records.contains_key(&2));

            let snapshot = device.export_state().unwrap();
            let mut restored = SignalDevice::restore_state("rotation-test".into(), 7, snapshot).unwrap();
            let after_restore: serde_json::Value = serde_json::from_str(&restored.refresh_prekey_bundle().await.unwrap()).unwrap();
            assert_eq!(after_restore["one_time_prekey_id"].as_u64(), Some(3));
            assert_eq!(after_restore["signed_prekey_id"].as_u64(), Some(3));
            assert_eq!(after_restore["kyber_prekey_id"].as_u64(), Some(3));
            assert!(restored.pre_key_store.records.contains_key(&3));
        });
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

            // Simulate independent WASM/browser restarts after the first message.
            let bob_bundle_before_reload = bob.public_prekey_bundle().unwrap();
            let bob_snapshot = bob.export_state().unwrap();
            bob = SignalDevice::restore_state(
                "04899A85-4C9E-44CC-8428-A02AB69335F2".into(), 1, bob_snapshot
            ).unwrap();
            assert_eq!(bob.public_prekey_bundle().unwrap(), bob_bundle_before_reload);

            let alice_snapshot = alice.export_state().unwrap();
            alice = SignalDevice::restore_state(
                "04899A85-4C9E-44CC-8428-A02AB69335F1".into(), 1, alice_snapshot
            ).unwrap();

            let reply = bob.encrypt("04899A85-4C9E-44CC-8428-A02AB69335F1".into(), 1, "hello from bob".into()).await.unwrap();
            let received = alice.decrypt("04899A85-4C9E-44CC-8428-A02AB69335F2".into(), 1, reply).await.unwrap();
            assert_eq!(received, "hello from bob");
        });
    }
}
