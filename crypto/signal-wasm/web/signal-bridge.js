// Experimental Signal PQXDH browser bridge. Not wired into the live composer.
import { openSignalVault, runAtomicSignalOperation, createSignalDeviceAdapter } from './signal-vault.js';
const PROTOCOL = 'signal-pqxdh-v1';
const DEVICE_RE = /^[A-Za-z0-9_-]{8,64}$/;
function requireInteger(value,min,max,name){const n=Number(value);if(!Number.isInteger(n)||n<min||n>max)throw new TypeError('Invalid '+name);return n;}
function bytesToBase64(bytes){if(!Array.isArray(bytes)&&!(bytes instanceof Uint8Array))throw new TypeError('Invalid public prekey bytes');const data=bytes instanceof Uint8Array?bytes:Uint8Array.from(bytes);let binary='';for(let i=0;i<data.length;i+=0x8000)binary+=String.fromCharCode(...data.subarray(i,i+0x8000));return btoa(binary);}
function normalizeBundle(bundle){
 if(!bundle||bundle.protocol!==PROTOCOL)throw new Error('signal_protocol_mismatch');
 const asBase64=(value,name)=>{if(typeof value==='string')return value;try{return bytesToBase64(value);}catch(_){throw new Error('signal_bundle_invalid_'+name);}};
 const out={protocol:PROTOCOL,registration_id:requireInteger(bundle.registration_id,1,16380,'registration ID'),device_id:requireInteger(bundle.device_id,1,16380,'Signal device ID'),identity_key:asBase64(bundle.identity_key,'identity_key'),one_time_prekey_id:requireInteger(bundle.one_time_prekey_id,1,0xffffffff,'one-time prekey ID'),one_time_prekey_public:asBase64(bundle.one_time_prekey_public,'one_time_prekey_public'),signed_prekey_id:requireInteger(bundle.signed_prekey_id,1,0xffffffff,'signed prekey ID'),signed_prekey_public:asBase64(bundle.signed_prekey_public,'signed_prekey_public'),signed_prekey_signature:asBase64(bundle.signed_prekey_signature,'signed_prekey_signature'),kyber_prekey_id:requireInteger(bundle.kyber_prekey_id,1,0xffffffff,'Kyber prekey ID'),kyber_prekey_public:asBase64(bundle.kyber_prekey_public,'kyber_prekey_public'),kyber_prekey_signature:asBase64(bundle.kyber_prekey_signature,'kyber_prekey_signature')};
 for(const k of ['identity_key','one_time_prekey_public','signed_prekey_public','signed_prekey_signature','kyber_prekey_public','kyber_prekey_signature'])if(typeof out[k]!=='string'||!/^[A-Za-z0-9+/]+={0,2}$/.test(out[k]))throw new Error('signal_bundle_invalid_'+k);
 const pool=Array.isArray(bundle.one_time_prekeys)&&bundle.one_time_prekeys.length?bundle.one_time_prekeys:[{id:out.one_time_prekey_id,public_key:out.one_time_prekey_public}];
 if(pool.length>100)throw new Error('signal_prekey_pool_too_large');
 out.one_time_prekeys=pool.map(x=>{const id=requireInteger(x?.id,1,0xffffffff,'one-time prekey ID');const publicKey=asBase64(x?.public_key,'one_time_prekey');if(!/^[A-Za-z0-9+/]+={0,2}$/.test(publicKey))throw new Error('signal_bundle_invalid_one_time_prekey');return{id,public_key:publicKey};});
 if(!out.one_time_prekeys.some(x=>x.id===out.one_time_prekey_id&&x.public_key===out.one_time_prekey_public))throw new Error('signal_primary_prekey_missing_from_pool');
 return out;
}
async function loadWasm(base){base=String(base||'').replace(/\/$/,'');if(!base)throw new Error('signal_wasm_path_missing');const m=await import(/* webpackIgnore: true */ `${base}/marin_signal_wasm.js`);await m.default(`${base}/marin_signal_wasm_bg.wasm`);return m;}
export async function createSignalBridge({userId,deviceId,signalDeviceId,restBase,authToken,wasmBase,wasmModule,fetchImpl=globalThis.fetch,indexedDBImpl=globalThis.indexedDB,cryptoImpl=globalThis.crypto}={}){
 const accountId=String(userId??'');if(!/^\d+$/.test(accountId)||Number(accountId)<1)throw new TypeError('A numeric WordPress userId is required');
 if(typeof deviceId!=='string'||!DEVICE_RE.test(deviceId))throw new TypeError('A registered deviceId is required');
 if(typeof restBase!=='string'||!restBase||typeof authToken!=='string'||!authToken)throw new TypeError('REST base URL and authorization token are required');
 if(typeof fetchImpl!=='function')throw new TypeError('Fetch is unavailable');
 let queue=Promise.resolve(),closed=false;
 async function api(path,method='GET',body){if(closed)throw new Error('signal_bridge_closed');const res=await fetchImpl(restBase.replace(/\/$/,'')+path,{method,cache:'no-store',headers:{Authorization:'Bearer '+authToken,'Content-Type':'application/json'},...(body===undefined?{}:{body:JSON.stringify(body)})});const data=await res.json().catch(()=>({}));if(!res.ok){const e=new Error(data.error||'http_'+res.status);e.code=data.error||'http_'+res.status;e.status=res.status;throw e;}return data;}
 const reservation=await api('/e2ee/signal/device-id','POST',{deviceId});
 const numericDeviceId=requireInteger(reservation.signalDeviceId,1,16380,'reserved Signal device ID');
 if(signalDeviceId!==undefined&&Number(signalDeviceId)!==numericDeviceId)throw new Error('signal_device_id_reservation_mismatch');
 const wasm=wasmModule||await loadWasm(wasmBase),{createDevice,restoreDevice}=createSignalDeviceAdapter(wasm.SignalDevice);
 const vault=await openSignalVault({accountId,deviceId,indexedDBImpl,cryptoImpl});
 function atomic(operation){const run=queue.then(()=>{if(closed)throw new Error('signal_bridge_closed');return runAtomicSignalOperation({vault,name:accountId,deviceId:numericDeviceId,createDevice,restoreDevice,operation});});queue=run.catch(()=>{});return run;}
 async function currentPublicBundle(){const json=await atomic(async d=>{const b=JSON.parse(d.public_prekey_bundle());if(typeof d.generateOneTimePrekeyPool==='function'){const pool=JSON.parse(await d.generateOneTimePrekeyPool(20));b.one_time_prekeys=pool.map(x=>({id:x.id,public_key:bytesToBase64(x.public_key)}));}return JSON.stringify(b);});return normalizeBundle(JSON.parse(json));}
 async function publish(bundle){return api('/e2ee/signal/bundles','POST',{deviceId,...normalizeBundle(bundle)});}
 try{await publish(await currentPublicBundle());}catch(e){vault.close();closed=true;throw e;}
 return Object.freeze({protocol:PROTOCOL,deviceId,signalDeviceId:numericDeviceId,
  async publishCurrentBundle(){return publish(await currentPublicBundle());},
  async refreshPreKeyBundle(){await atomic(d=>d.refreshPreKeyBundle());return publish(await currentPublicBundle());},
  async listPeerDevices(peerUserId){const peer=requireInteger(peerUserId,1,Number.MAX_SAFE_INTEGER,'peer user ID');const r=await api('/e2ee/signal/devices/'+peer);return Array.isArray(r.devices)?r.devices:[];},
  async claimPeerBundle(peerUserId,peerDeviceId){const peer=requireInteger(peerUserId,1,Number.MAX_SAFE_INTEGER,'peer user ID');if(typeof peerDeviceId!=='string'||!DEVICE_RE.test(peerDeviceId))throw new TypeError('Invalid peer device ID');const path='/e2ee/signal/devices/'+peer+'/'+encodeURIComponent(peerDeviceId)+'/claim';for(let attempt=0;attempt<3;attempt++){try{return normalizeBundle(await api(path,'POST',{}));}catch(e){if(e.code!=='signal_one_time_prekey_race'||attempt===2)throw e;}}throw new Error('signal_prekey_claim_failed');},
  async beginSession(peerUserId,bundle){const peer=requireInteger(peerUserId,1,Number.MAX_SAFE_INTEGER,'peer user ID');const b=normalizeBundle(bundle);return atomic(d=>d.begin_session(String(peer),b.device_id,JSON.stringify(b)));},
  async encrypt(peerUserId,peerSignalDeviceId,plaintext){const peer=requireInteger(peerUserId,1,Number.MAX_SAFE_INTEGER,'peer user ID'),dev=requireInteger(peerSignalDeviceId,1,16380,'peer Signal device ID');if(typeof plaintext!=='string'||!plaintext.length)throw new TypeError('Plaintext is required');return atomic(d=>d.encrypt(String(peer),dev,plaintext));},
  async decrypt(peerUserId,peerSignalDeviceId,envelopeJson){const peer=requireInteger(peerUserId,1,Number.MAX_SAFE_INTEGER,'peer user ID'),dev=requireInteger(peerSignalDeviceId,1,16380,'peer Signal device ID');if(typeof envelopeJson!=='string'||!envelopeJson)throw new TypeError('Signal envelope is required');return atomic(d=>d.decrypt(String(peer),dev,envelopeJson));},
  async close(){await queue;if(!closed){closed=true;vault.close();}}
 });
}
export {normalizeBundle};