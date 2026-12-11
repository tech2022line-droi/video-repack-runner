import { createHash, createHmac, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync } from 'node:crypto';
import { pathToFileURL } from 'node:url';

// Only the previously reviewed owner347 candidate may be renewed. No deployment API is used.
export const C = Object.freeze({worker:'techline-video-v2', prior:'e3c37a3b-741e-44d0-b0ff-f76fb63c4de9', staged:'3caadcf3-178c-4ac4-9f8a-0cbd867ff886', index:'6b838875fab799181bd3ffc9a046fcafc21d439c209c9927c25e9c7b8d7da8a1', code:'16e21a77bd0723cdc495aa5ea44300084346e74a8995e2f7bb76e33fc791f8dc', codeBytes:666042, rotation:'20261211-owner347-authority-begin-6035', host:'https://techlineacademy.online', origin:'https://techline-video-v2.tech-2022-line.workers.dev'});
const OFFER_PIN = 'b112a4ec541201e3d22ea6ea6ca5bc4ae398b6d3ca3fa9bf6424e0b1002ab373'; // Set only from the verified fresh host receipt.
const OFFER_B64 = 'eyJhY3RpdmF0aW9uX2F1dGhvcml6ZWQiOmZhbHNlLCJiZWdpbl9zaGEyNTYiOiI2ZjA2YmRjNTY2ZGU4YWY2MmE2YWZjNjFkNzI2NjFkOWFkMGJmMGZkMDg2Y2E0NzM5YWZlYzc1NTRjODUxNzMxIiwiY2FuZGlkYXRlX3NoYTI1NiI6IjE2ZTIxYTc3YmQwNzIzY2RjNDk1YWE1ZWE0NDMwMDA4NDM0NmU3NGE4OTk1ZTJmN2JiNzZlMzNmYzc5MWY4ZGMiLCJleHBpcmVzX2F0IjoxNzk3MDIxNjUyLCJob3N0X3B1YmxpYyI6Ik1Ga3dFd1lIS29aSXpqMENBUVlJS29aSXpqMERBUWNEUWdBRUhXRGdTUGlkdnNwSTlnc3hBTGs3UXRRMnNnekxXVTE2VXplSy96MHYrbXFzanNtWFZVWHZ4YnRJUFBqamErb1hRM0JlQTJaWU9udzhBSUlpV1RwYjJRPT0iLCJwcmlvcl92ZXJzaW9uIjoiZTNjMzdhM2ItNzQxZS00NGQwLWIwZmYtZjc2ZmI2M2M0ZGU5Iiwicm90YXRpb25faWQiOiIyMDI2MTIxMS1vd25lcjM0Ny1hdXRob3JpdHktYmVnaW4tNjAzNSIsInN0YXR1cyI6Imhvc3RfcHVibGljX3ByZXBhcmVkIn0=';
const sha = v => createHash('sha256').update(v).digest('hex');
const must = (v, label) => { if (!v) throw new Error(label); };
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const now = () => Math.floor(Date.now()/1000);
const sortJSON = v => JSON.stringify(Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0)));
export function readOffer(encoded, pin, clock=now()) {
  must(typeof encoded==='string' && typeof pin==='string' && /^[a-f0-9]{64}$/.test(pin),'OFFER_NOT_PINNED');
  const raw=Buffer.from(encoded,'base64');
  must(raw.length>0 && raw.length<2048 && raw.toString('base64')===encoded,'OFFER_FORMAT');
  const v=JSON.parse(raw);
  must(Object.keys(v).sort().join(',')==='activation_authorized,begin_sha256,candidate_sha256,expires_at,host_public,prior_version,rotation_id,status','OFFER_FIELDS');
  must(sha(sortJSON(v))===pin && v.status==='host_public_prepared' && v.activation_authorized===false && v.rotation_id===C.rotation && v.candidate_sha256===C.code && v.prior_version===C.prior,'OFFER_CONTEXT');
  must(Number.isSafeInteger(v.expires_at) && clock+30<v.expires_at && v.expires_at<=clock+14400,'OFFER_EXPIRED');
  const begin=JSON.stringify({candidate_sha256:C.code,expires_at:v.expires_at,prior_version:C.prior,rotation_id:C.rotation,schema:'tl-rotation-begin-v1'})+'\n';
  must(sha(begin)===v.begin_sha256,'OFFER_BEGIN_PIN');
  must(typeof v.host_public==='string' && /^[A-Za-z0-9+/]{122}==$/.test(v.host_public),'OFFER_KEY_FORMAT');
  const der=Buffer.from(v.host_public,'base64');
  must(der.length===91 && der.toString('base64')===v.host_public,'OFFER_KEY_BYTES');
  const host=createPublicKey({key:der,type:'spki',format:'der'});
  must(host.asymmetricKeyType==='ec' && host.asymmetricKeyDetails.namedCurve==='prime256v1','OFFER_CURVE');
  return {v,host};
}
const common=Object.freeze({VIDEO_INDEX_SHA256:C.index,VIDEO_INDEX_EXPECTED_COUNT:'355',PARENT_ORIGINS:C.host+' https://www.techlineacademy.online'});
const extra=Object.freeze({WORKER_PUBLIC_ORIGIN:C.origin,PLAYBACK_AUTHORITY_ORIGIN:C.host});
const secretNames=['MEDIA_KEK_HEX','WEB_BRIDGE_SECRET','WEB_LINK_SECRET_V2'];
export function checkBindings(bindings, staged) {
  must(Array.isArray(bindings) && bindings.length===(staged?9:7),'BINDING_COUNT');
  const m=new Map(bindings.map(b=>[b.name,b]));
  must(m.size===bindings.length,'BINDING_DUPLICATE');
  must(m.get('VIDEOS')?.type==='r2_bucket' && m.get('VIDEOS').bucket_name==='techline-videos' && !m.get('VIDEOS').jurisdiction,'BUCKET_DRIFT');
  for(const [name,value] of Object.entries(staged?{...common,...extra}:common)) must(m.get(name)?.type==='plain_text' && m.get(name).text===value,'TEXT_DRIFT');
  for(const name of secretNames) must(m.get(name)?.type==='secret_text' || (staged && name==='MEDIA_KEK_HEX' && m.get(name)?.type==='inherit'),'SECRET_DRIFT');
}
export function verifyActive(deployments) {
  const v=deployments?.deployments?.[0]?.versions;
  must(v?.length===1 && v[0].version_id===C.prior && v[0].percentage===100,'ACTIVE_DRIFT');
}
export function verifiedModule(version, id) {
  must(version.id===id && version.main_module==='worker.mjs' && Array.isArray(version.modules) && version.modules.length===1,'MODULE_METADATA');
  const m=version.modules[0];
  must(m.name==='worker.mjs' && m.content_type==='application/javascript+module' && typeof m.content_base64==='string','MODULE_TYPE');
  const code=Buffer.from(m.content_base64,'base64');
  must(code.length===C.codeBytes && code.toString('base64')===m.content_base64 && sha(code)===C.code,'MODULE_PIN');
  return {name:m.name,content_type:m.content_type,content_base64:m.content_base64};
}
const dateOnly=v=>typeof v==='string' && /^2026-12-09(?:T00:00:00Z)?$/.test(v);
const flags=v=>Array.isArray(v??[]) && (v??[]).every(x=>typeof x==='string') ? JSON.stringify([...(v??[])].sort()) : null;
export async function inspect(api, source=C.staged) {
  const [active,list,cfg,prior,staged]=await Promise.all([api('legacy','/deployments'),api('legacy','/versions'),api('legacy','/settings'),api('legacy','/versions/'+C.prior),api('beta','/versions/'+source+'?include=modules')]);
  verifyActive(active);
  must(list?.items?.[0]?.id===source && source!==C.prior,'LATEST_DRIFT');
  must(prior.id===C.prior && dateOnly(cfg.compatibility_date) && dateOnly(staged.compatibility_date) && flags(cfg.compatibility_flags)!==null && flags(cfg.compatibility_flags)===flags(staged.compatibility_flags),'COMPATIBILITY_DRIFT');
  const count = v => Array.isArray(v) ? v.length : 'missing';
  console.log('BINDING_COUNTS settings='+count(cfg.bindings)+' prior='+count(prior.resources?.bindings)+' staged='+count(staged.bindings));
  checkBindings(cfg.bindings,true); checkBindings(prior.resources?.bindings,false); checkBindings(staged.bindings,true);
  const module=verifiedModule(staged,source);
  return {module,compatibility_date:'2026-12-09',compatibility_flags:cfg.compatibility_flags??[]};
}
export function deriveAuthority(offer) {
  const pair=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const workerPublic=pair.publicKey.export({type:'spki',format:'der'}).toString('base64');
  const salt=Buffer.from(sha(['TL-AUTHORITY-ECDH-v1',C.rotation,C.code,offer.v.host_public,workerPublic].join('\n')),'hex');
  const shared=diffieHellman({privateKey:pair.privateKey,publicKey:offer.host});
  const derive=role=>Buffer.from(hkdfSync('sha256',shared,salt,'TL-AUTHORITY-ECDH-KEY-v1/'+role,32));
  const link=derive('link'),bridge=derive('bridge');
  must(!link.equals(bridge),'KEY_SEPARATION');
  const proof=(role,k)=>createHmac('sha256',k).update('TL-AUTHORITY-ECDH-PROOF-v1\n'+role+'\n'+salt.toString('hex')).digest('hex');
  return {link,bridge,workerPublic,proofs:{link:proof('link',link),bridge:proof('bridge',bridge)}};
}
export function payload(candidate, keys) {
  const plain=(name,text)=>({type:'plain_text',name,text});
  return {main_module:'worker.mjs',modules:[candidate.module],compatibility_date:candidate.compatibility_date,compatibility_flags:candidate.compatibility_flags,bindings:[{type:'inherit',name:'MEDIA_KEK_HEX',version_id:C.prior},{type:'r2_bucket',name:'VIDEOS',bucket_name:'techline-videos'},...Object.entries({...common,...extra}).map(([n,t])=>plain(n,t)),{type:'secret_text',name:'WEB_LINK_SECRET_V2',text:keys.link.toString('hex')},{type:'secret_text',name:'WEB_BRIDGE_SECRET',text:keys.bridge.toString('hex')}]};
}
export async function renew(api, encoded, pin, emit=()=>{}, clock=now) {
  const offer=readOffer(encoded,pin,clock());
  const staged=await inspect(api);
  const keys=deriveAuthority(offer);
  must(clock()+30<offer.v.expires_at,'OFFER_EXPIRED_BEFORE_UPLOAD');
  // The key is inherited from the exact still-active version, never from latest.
  const uploaded=await api('beta','/versions?deploy=false','POST',payload(staged,keys));
  const id=uploaded.id;
  must(typeof id==='string' && uuid.test(id) && id!==C.prior && id!==C.staged,'NEW_VERSION_ID');
  const receipt={schema:'tl-rotation-finish-v1',rotation_id:C.rotation,candidate_sha256:C.code,prior_version:C.prior,expires_at:offer.v.expires_at,begin_sha256:offer.v.begin_sha256,inactive_version:id,host_public:offer.v.host_public,worker_public:keys.workerPublic,proofs:keys.proofs};
  emit('INACTIVE_UPLOAD_ACCEPTED='+id);
  emit('INACTIVE_UNVERIFIED_PUBLIC_TRANSCRIPT='+JSON.stringify(receipt));
  const checked=await inspect(api,id);
  must(checked.module.content_base64===staged.module.content_base64,'READBACK_DRIFT');
  must(clock()<offer.v.expires_at,'OFFER_EXPIRED_AFTER_UPLOAD');
  emit('INACTIVE_AUTHORITY_RECEIPT='+JSON.stringify(receipt));
  return receipt;
}
async function main() {
  const {GITHUB_RUN_ID:run,GITHUB_RUN_ATTEMPT:attempt,GITHUB_REPOSITORY:repo,GITHUB_SHA:commit,CF_ACCOUNT_ID:account,CF_V2_TEMP_TOKEN:token}=process.env;
  must(repo==='tech2022line-droi/video-repack-runner' && /^\d+$/.test(run) && attempt==='1' && /^[a-f0-9]{40}$/.test(commit) && /^[a-f0-9]{32}$/.test(account) && token,'RUN_CONTEXT');
  const base='https://api.cloudflare.com/client/v4/accounts/'+account+'/workers/';
  async function api(kind,path,method='GET',body) {
    must((kind==='legacy' || kind==='beta') && (method==='GET' || (kind==='beta' && method==='POST' && path==='/versions?deploy=false')),'API_SCOPE');
    const response=await fetch(base+(kind==='legacy'?'scripts/':'workers/')+C.worker+path,{method,headers:{Authorization:'Bearer '+token,...(body?{'Content-Type':'application/json'}:{})},body:body?JSON.stringify(body):undefined,redirect:'error',signal:AbortSignal.timeout(25000)});
    if(!response.ok){await response.body?.cancel();throw new Error('CF_'+method+'_'+response.status);}
    const reader=response.body.getReader(), chunks=[];let size=0;
    try{for(;;){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;must(size<=4194304,'API_RESPONSE_SIZE');chunks.push(value);}}
    finally{await reader.cancel();reader.releaseLock();}
    const data=JSON.parse(Buffer.concat(chunks,size));must(data.success===true && data.result,'API_ENVELOPE');return data.result;
  }
  // Upload already accepted on run 48828540964. Never repeat the POST.
  must(process.argv[2]==='probe','UPLOAD_ALREADY_ACCEPTED_USE_PROBE');
  const offer=readOffer(OFFER_B64,OFFER_PIN);
  const receipt={"schema":"tl-rotation-finish-v1","rotation_id":"20261211-owner347-authority-begin-6035","candidate_sha256":"16e21a77bd0723cdc495aa5ea44300084346e74a8995e2f7bb76e33fc791f8dc","prior_version":"e3c37a3b-741e-44d0-b0ff-f76fb63c4de9","expires_at":1797021652,"begin_sha256":"6f06bdc566de8af62a6afc61d72661d9ad0bf0fd086ca4739afec7554c851731","inactive_version":"1266bed1-faf8-499d-b747-c05b2e143feb","host_public":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEHWDgSPidvspI9gsxALk7QtQ2sgzLWU16UzeK/z0v+mqsjsmXVUXvxbtIPPjja+oXQ3BeA2ZYOnw8AIIiWTpb2Q==","worker_public":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEGb10NJ3bxj2Y/yMgKaB6+rVFg4Avc7ThpYbLhk/GxU58XRpOxQMcPqZI8iZox9skIPwmLLB4dYkmw5ghn1npkA==","proofs":{"link":"b37574c1d28c2a554a7de76d2dc32ec14772ab51abb700e724bcea3c3e217726","bridge":"c2873c6d2b27c88d1501eafadd0733dcb07acb94b430088cf7a75c4b95c82956"}};
  must(receipt.rotation_id===offer.v.rotation_id && receipt.candidate_sha256===offer.v.candidate_sha256 && receipt.prior_version===offer.v.prior_version && receipt.expires_at===offer.v.expires_at && receipt.begin_sha256===offer.v.begin_sha256 && receipt.host_public===offer.v.host_public,'RECOVERY_TRANSCRIPT_DRIFT');
  const readOnly=(kind,path,method='GET')=>{must(method==='GET','RECOVERY_READ_ONLY');return api(kind,path,'GET');};
  await inspect(readOnly,receipt.inactive_version);
  must(now()<offer.v.expires_at,'RECOVERY_EXPIRED');
  console.log('INACTIVE_AUTHORITY_RECEIPT='+JSON.stringify(receipt));
}
if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href)main().catch(e=>{console.error('OWNER347_RENEWAL_STOP: '+(/^[A-Z0-9_]{3,100}$/.test(e?.message??'')?e.message:'BOUNDARY_OR_TRANSPORT'));process.exitCode=1;});
