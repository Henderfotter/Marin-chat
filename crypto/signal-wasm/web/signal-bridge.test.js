import { test } from 'node:test';
import assert from 'node:assert/strict';
import { indexedDB } from 'fake-indexeddb';
import { webcrypto } from 'node:crypto';
import { createSignalBridge, normalizeBundle } from './signal-bridge.js';

const bytes = n => Array.from({length:n}, (_,i)=>(i+1)%255);
const bundle = () => ({
  protocol:'signal-pqxdh-v1', registration_id:7, device_id:9,
  identity_key:bytes(33), one_time_prekey_id:1, one_time_prekey_public:bytes(33),
  signed_prekey_id:2, signed_prekey_public:bytes(33), signed_prekey_signature:bytes(64),
  kyber_prekey_id:3, kyber_prekey_public:bytes(1568), kyber_prekey_signature:bytes(64)
});

test('normalizes Rust byte vectors and validates a complete one-time prekey pool',()=>{
  const b=bundle();
  b.one_time_prekeys=[{id:1,public_key:bytes(33)},{id:4,public_key:bytes(33)}];
  const normalized=normalizeBundle(b);
  assert.equal(normalized.identity_key.length,44);
  assert.equal(normalized.kyber_prekey_public.length,2092);
  assert.equal(normalized.one_time_prekeys.length,2);
  assert.throws(()=>normalizeBundle({...b,one_time_prekeys:[{id:4,public_key:bytes(33)}]}),/primary_prekey_missing/);
});

test('reserves a device ID, commits local pool state, then publishes public pool',async()=>{
  const calls=[];
  class FakeDevice {
    constructor(state){this.state=state;}
    static async create(){return new FakeDevice({bundle:bundle(),counter:0});}
    static restoreState(_name,_id,json){return new FakeDevice(JSON.parse(json));}
    public_prekey_bundle(){return JSON.stringify(this.state.bundle);}
    async generateOneTimePrekeyPool(count){
      return JSON.stringify(Array.from({length:count},(_,i)=>({id:i+1,public_key:bytes(33)})));
    }
    exportState(){return JSON.stringify(this.state);}
  }
  const fetchImpl=async(url,options)=>{
    calls.push({url,options});
    if(url.endsWith('/device-id')) return {ok:true,status:200,json:async()=>({signalDeviceId:9})};
    if(url.endsWith('/bundles')) return {ok:true,status:200,json:async()=>({ok:true,publishedPrekeys:20})};
    throw new Error('unexpected route '+url);
  };
  const bridge=await createSignalBridge({
    userId:42,deviceId:'browser-device-123',restBase:'https://example.test/wp-json/premium-pf-chat/v1',
    authToken:'test-token',wasmModule:{SignalDevice:FakeDevice},fetchImpl,indexedDBImpl:indexedDB,
    cryptoImpl:{subtle:webcrypto.subtle,getRandomValues:webcrypto.getRandomValues.bind(webcrypto)}
  });
  assert.equal(bridge.signalDeviceId,9);
  const publish=JSON.parse(calls[1].options.body);
  assert.equal(publish.one_time_prekeys.length,20);
  assert.equal(publish.one_time_prekeys[0].id,1);
  assert.equal(publish.one_time_prekeys[19].id,20);
  await bridge.close();
});

test('rejects an invalid prekey pool rather than silently downgrading',()=>{
  const b=bundle();
  b.one_time_prekeys=Array.from({length:101},(_,i)=>({id:i+1,public_key:bytes(33)}));
  assert.throws(()=>normalizeBundle(b),/pool_too_large/);
});
