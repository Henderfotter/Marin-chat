//! Serializable libsignal protocol store.
//!
//! The store keeps protocol records in Rust-owned maps and can export/import a
//! versioned snapshot. Callers must encrypt snapshots in the browser vault and
//! only publish operation results after the corresponding snapshot is committed.

use std::collections::BTreeMap;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use libsignal_protocol::{
    CiphertextMessageType, IdentityChange, IdentityKey, IdentityKeyPair,
    KyberPreKeyId, KyberPreKeyRecord, PreKeyId, PreKeyRecord, PreKeyStore,
    ProtocolAddress, PublicKey, SenderKeyRecord, SenderKeyStore, SessionRecord,
    SessionStore, SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord,
    SignedPreKeyStore, KyberPreKeyStore, IdentityKeyStore, Direction,
    GenericSignedPreKey,
};

const SNAPSHOT_VERSION: u32 = 1;

#[derive(Clone, Serialize, Deserialize)]
pub struct StoreSnapshot {
    pub schema: u32,
    pub identity_key_pair: Vec<u8>,
    pub registration_id: u32,
    pub identities: BTreeMap<String, Vec<u8>>,
    pub sessions: BTreeMap<String, Vec<u8>>,
    pub pre_keys: BTreeMap<u32, Vec<u8>>,
    pub signed_pre_keys: BTreeMap<u32, Vec<u8>>,
    pub kyber_pre_keys: BTreeMap<u32, Vec<u8>>,
    pub kyber_replay: BTreeMap<String, Vec<Vec<u8>>>,
    pub sender_keys: BTreeMap<String, Vec<u8>>,
}

fn address_key(address: &ProtocolAddress) -> String {
    format!("{}#{}", address.name(), u32::from(address.device_id()))
}

fn sender_key(address: &ProtocolAddress, distribution: Uuid) -> String {
    format!("{}#{}#{}", address.name(), u32::from(address.device_id()), distribution)
}

fn replay_key(kyber_id: KyberPreKeyId, ec_id: SignedPreKeyId) -> String {
    format!("{}#{}", u32::from(kyber_id), u32::from(ec_id))
}

#[derive(Clone)]
pub struct DurableProtocolStore {
    snapshot: StoreSnapshot,
}

impl DurableProtocolStore {
    pub fn new(identity: IdentityKeyPair, registration_id: u32) -> Self {
        Self {
            snapshot: StoreSnapshot {
                schema: SNAPSHOT_VERSION,
                identity_key_pair: identity.serialize().to_vec(),
                registration_id,
                identities: BTreeMap::new(),
                sessions: BTreeMap::new(),
                pre_keys: BTreeMap::new(),
                signed_pre_keys: BTreeMap::new(),
                kyber_pre_keys: BTreeMap::new(),
                kyber_replay: BTreeMap::new(),
                sender_keys: BTreeMap::new(),
            },
        }
    }

    pub fn from_snapshot(snapshot: StoreSnapshot) -> Result<Self, SignalProtocolError> {
        if snapshot.schema != SNAPSHOT_VERSION || !(1..=16380).contains(&snapshot.registration_id) {
            return Err(SignalProtocolError::InvalidProtobufEncoding);
        }
        // Validate every record before accepting a snapshot into a live store.
        IdentityKeyPair::try_from(snapshot.identity_key_pair.as_slice())?;
        for bytes in snapshot.identities.values() { IdentityKey::decode(bytes)?; }
        for bytes in snapshot.sessions.values() { SessionRecord::deserialize(bytes)?; }
        for bytes in snapshot.pre_keys.values() { PreKeyRecord::deserialize(bytes)?; }
        for bytes in snapshot.signed_pre_keys.values() { SignedPreKeyRecord::deserialize(bytes)?; }
        for bytes in snapshot.kyber_pre_keys.values() { KyberPreKeyRecord::deserialize(bytes)?; }
        for bytes in snapshot.sender_keys.values() { SenderKeyRecord::deserialize(bytes)?; }
        Ok(Self { snapshot })
    }

    pub fn export_snapshot(&self) -> StoreSnapshot {
        self.snapshot.clone()
    }

    fn identity_pair(&self) -> Result<IdentityKeyPair, SignalProtocolError> {
        IdentityKeyPair::try_from(self.snapshot.identity_key_pair.as_slice())
    }
}

#[async_trait(?Send)]
impl IdentityKeyStore for DurableProtocolStore {
    async fn get_identity_key_pair(&self) -> Result<IdentityKeyPair, SignalProtocolError> {
        self.identity_pair()
    }

    async fn get_local_registration_id(&self) -> Result<u32, SignalProtocolError> {
        Ok(self.snapshot.registration_id)
    }

    async fn save_identity(&mut self, address: &ProtocolAddress, identity: &IdentityKey) -> Result<IdentityChange, SignalProtocolError> {
        let key = address_key(address);
        let encoded = identity.serialize().to_vec();
        let changed = self.snapshot.identities.get(&key).is_some_and(|old| old != &encoded);
        self.snapshot.identities.insert(key, encoded);
        Ok(IdentityChange::from_changed(changed))
    }

    async fn is_trusted_identity(&self, address: &ProtocolAddress, identity: &IdentityKey, _direction: Direction) -> Result<bool, SignalProtocolError> {
        match self.snapshot.identities.get(&address_key(address)) {
            None => Ok(true),
            Some(bytes) => Ok(IdentityKey::decode(bytes)? == *identity),
        }
    }

    async fn get_identity(&self, address: &ProtocolAddress) -> Result<Option<IdentityKey>, SignalProtocolError> {
        self.snapshot.identities.get(&address_key(address))
            .map(|bytes| IdentityKey::decode(bytes))
            .transpose()
    }
}

#[async_trait(?Send)]
impl PreKeyStore for DurableProtocolStore {
    async fn get_pre_key(&self, id: PreKeyId) -> Result<PreKeyRecord, SignalProtocolError> {
        let bytes = self.snapshot.pre_keys.get(&u32::from(id)).ok_or(SignalProtocolError::InvalidPreKeyId)?;
        PreKeyRecord::deserialize(bytes)
    }
    async fn save_pre_key(&mut self, id: PreKeyId, record: &PreKeyRecord) -> Result<(), SignalProtocolError> {
        self.snapshot.pre_keys.insert(u32::from(id), record.serialize()?);
        Ok(())
    }
    async fn remove_pre_key(&mut self, id: PreKeyId) -> Result<(), SignalProtocolError> {
        self.snapshot.pre_keys.remove(&u32::from(id));
        Ok(())
    }
}

#[async_trait(?Send)]
impl SignedPreKeyStore for DurableProtocolStore {
    async fn get_signed_pre_key(&self, id: SignedPreKeyId) -> Result<SignedPreKeyRecord, SignalProtocolError> {
        let bytes = self.snapshot.signed_pre_keys.get(&u32::from(id)).ok_or(SignalProtocolError::InvalidSignedPreKeyId)?;
        SignedPreKeyRecord::deserialize(bytes)
    }
    async fn save_signed_pre_key(&mut self, id: SignedPreKeyId, record: &SignedPreKeyRecord) -> Result<(), SignalProtocolError> {
        self.snapshot.signed_pre_keys.insert(u32::from(id), record.serialize()?);
        Ok(())
    }
}

#[async_trait(?Send)]
impl KyberPreKeyStore for DurableProtocolStore {
    async fn get_kyber_pre_key(&self, id: KyberPreKeyId) -> Result<KyberPreKeyRecord, SignalProtocolError> {
        let bytes = self.snapshot.kyber_pre_keys.get(&u32::from(id)).ok_or(SignalProtocolError::InvalidKyberPreKeyId)?;
        KyberPreKeyRecord::deserialize(bytes)
    }
    async fn save_kyber_pre_key(&mut self, id: KyberPreKeyId, record: &KyberPreKeyRecord) -> Result<(), SignalProtocolError> {
        self.snapshot.kyber_pre_keys.insert(u32::from(id), record.serialize()?);
        Ok(())
    }
    async fn mark_kyber_pre_key_used(&mut self, kyber_id: KyberPreKeyId, ec_id: SignedPreKeyId, base_key: &PublicKey) -> Result<(), SignalProtocolError> {
        let seen = self.snapshot.kyber_replay.entry(replay_key(kyber_id, ec_id)).or_default();
        let encoded = base_key.serialize().to_vec();
        if seen.contains(&encoded) {
            return Err(SignalProtocolError::InvalidMessage(CiphertextMessageType::PreKey, "reused Kyber base key".into()));
        }
        seen.push(encoded);
        Ok(())
    }
}

#[async_trait(?Send)]
impl SessionStore for DurableProtocolStore {
    async fn load_session(&self, address: &ProtocolAddress) -> Result<Option<SessionRecord>, SignalProtocolError> {
        self.snapshot.sessions.get(&address_key(address)).map(|bytes| SessionRecord::deserialize(bytes)).transpose()
    }
    async fn store_session(&mut self, address: &ProtocolAddress, record: &SessionRecord) -> Result<(), SignalProtocolError> {
        self.snapshot.sessions.insert(address_key(address), record.serialize()?);
        Ok(())
    }
}

#[async_trait(?Send)]
impl SenderKeyStore for DurableProtocolStore {
    async fn store_sender_key(&mut self, sender: &ProtocolAddress, distribution_id: Uuid, record: &SenderKeyRecord) -> Result<(), SignalProtocolError> {
        self.snapshot.sender_keys.insert(sender_key(sender, distribution_id), record.serialize()?);
        Ok(())
    }
    async fn load_sender_key(&mut self, sender: &ProtocolAddress, distribution_id: Uuid) -> Result<Option<SenderKeyRecord>, SignalProtocolError> {
        self.snapshot.sender_keys.get(&sender_key(sender, distribution_id)).map(|bytes| SenderKeyRecord::deserialize(bytes)).transpose()
    }
}

impl libsignal_protocol::ProtocolStore for DurableProtocolStore {}
