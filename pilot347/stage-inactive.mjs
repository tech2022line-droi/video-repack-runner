import { createHash, createHmac, createPublicKey, createDecipheriv, diffieHellman,
  generateKeyPairSync, hkdfSync, privateDecrypt, constants } from 'node:crypto';
import { mkdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const WORKER = 'techline-video-v2';
const PRIOR = 'e3c37a3b-741e-44d0-b0ff-f76fb63c4de9';
const INDEX = '6b838875fab799181bd3ffc9a046fcafc21d439c209c9927c25e9c7b8d7da8a1';
const CODE = '16e21a77bd0723cdc495aa5ea44300084346e74a8995e2f7bb76e33fc791f8dc';
const OFFER_PIN = 'd2520b1b62a744983207f0c41a4a6d439f0ea3f9f17da701b9d051f66c77d315';
const ROTATION = '20261211-owner347-authority-begin-6030';
const AUTHORITY = 'https://techlineacademy.online';
const WORKER_ORIGIN = 'https://techline-video-v2.tech-2022-line.workers.dev';
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const sha = value => createHash('sha256').update(value).digest('hex');
const hmac = (key, value) => createHmac('sha256', key).update(value).digest('hex');
const must = (value, code) => { if (!value) throw new Error(code); };
const keys = value => Object.keys(value).sort().join(',');
const now = () => Math.floor(Date.now() / 1000);

function publicKey(text) {
  must(typeof text === 'string' && /^[A-Za-z0-9+/]{122}==$/.test(text), 'OFFER_KEY_FORMAT');
  const bytes = Buffer.from(text, 'base64');
  must(bytes.length === 91 && bytes.toString('base64') === text, 'OFFER_KEY_BYTES');
  const key = createPublicKey({key:bytes,type:'spki',format:'der'});
  must(key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails.namedCurve === 'prime256v1', 'OFFER_CURVE');
  return key;
}

function readOffer(encoded) {
  const raw = Buffer.from(encoded ?? '', 'base64');
  must(raw.length > 0 && raw.length < 2048, 'OFFER_SIZE');
  const value = JSON.parse(raw);
  const canonical = JSON.stringify(Object.fromEntries(Object.entries(value).sort(([a],[b])=>a<b?-1:a>b?1:0)));
  must(sha(canonical) === OFFER_PIN, 'OFFER_RECEIPT_PIN');
  must(keys(value) === 'activation_authorized,begin_sha256,candidate_sha256,expires_at,host_public,prior_version,rotation_id,status', 'OFFER_FIELDS');
  must(value.status === 'host_public_prepared' && value.activation_authorized === false &&
    value.rotation_id === ROTATION && value.candidate_sha256 === CODE && value.prior_version === PRIOR, 'OFFER_CONTEXT');
  must(Number.isSafeInteger(value.expires_at) && value.expires_at > now() && value.expires_at <= now() + 3600, 'OFFER_EXPIRED');
  const begin = JSON.stringify({candidate_sha256:CODE,expires_at:value.expires_at,prior_version:PRIOR,rotation_id:ROTATION,schema:'tl-rotation-begin-v1'}) + '\n';
  must(sha(begin) === value.begin_sha256, 'OFFER_TRANSCRIPT');
  return {value, key:publicKey(value.host_public)};
}

async function body(response, limit) {
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      const {done,value} = await reader.read();
      if (done) break;
      size += value.byteLength;
      must(size <= limit, 'RESPONSE_SIZE');
      chunks.push(value);
    }
    return Buffer.concat(chunks, size);
  } finally { await reader.cancel(); reader.releaseLock(); }
}

function settings(value) {
  must(value.compatibility_date === '2026-12-09' &&
    Array.isArray(value.bindings) && value.bindings.length === 7, 'BASELINE_SETTINGS');
  const bindings = new Map(value.bindings.map(binding => [binding.name, binding]));
  const videos = bindings.get('VIDEOS');
  must(videos?.type === 'r2_bucket' && videos.bucket_name === 'techline-videos' && !videos.jurisdiction, 'BASELINE_BUCKET');
  for (const [name,text] of [['VIDEO_INDEX_SHA256',INDEX],['VIDEO_INDEX_EXPECTED_COUNT','355'],
    ['PARENT_ORIGINS',AUTHORITY + ' https://www.techlineacademy.online']]) {
    const binding = bindings.get(name);
    must(binding?.type === 'plain_text' && binding.text === text, 'BASELINE_TEXT');
  }
  for (const name of ['MEDIA_KEK_HEX','WEB_BRIDGE_SECRET','WEB_LINK_SECRET_V2']) {
    must(bindings.get(name)?.type === 'secret_text', 'BASELINE_SECRET');
  }
}

async function main() {
  const {GITHUB_RUN_ID:run,GITHUB_RUN_ATTEMPT:attempt,GITHUB_REPOSITORY:repo,GITHUB_SHA:commit} = process.env;
  const {value:offer, key:host} = readOffer(process.env.OFFER_B64);
  const account = process.env.CF_ACCOUNT_ID;
  const token = process.env.CF_V2_TEMP_TOKEN;
  must(repo === 'tech2022line-droi/video-repack-runner' && /^\d+$/.test(run) && attempt === '1' &&
    /^[a-f0-9]{40}$/.test(commit) && /^[a-f0-9]{32}$/.test(account) && token, 'RUN_CONTEXT');
  const aad = Buffer.from(['TL-347-CAPSULE-1',run,commit,CODE,offer.begin_sha256].join('\n'));
  const apiRoot = 'https://api.cloudflare.com/client/v4/accounts/' + account + '/workers/scripts/' + WORKER;
  async function api(path, method = 'GET', payload) {
    const response = await fetch(apiRoot + path,{method,body:payload,
      headers:{Authorization:'Bearer '+token},redirect:'error',signal:AbortSignal.timeout(20000)});
    if (!response.ok) {
      // Print only vetted provider error numbers from the bounded response.
      let codes = '';
      try {
        const error = JSON.parse(await body(response,65536));
        codes = (error.errors ?? []).filter(e => Number.isSafeInteger(e.code)).slice(0,4).map(e => e.code).join('_');
      } catch {}
      throw new Error('CF_' + method + '_' + response.status + (codes ? '_' + codes : ''));
    }
    const decoded = JSON.parse(await body(response,2097152));
    must(decoded.success === true && decoded.result, 'CF_ENVELOPE');
    return decoded.result;
  }
  async function verifyBaseline() {
    const [active,versions,cfg] = await Promise.all([api('/deployments'),api('/versions'),api('/settings')]);
    must(active.deployments?.[0]?.versions?.length === 1 &&
      active.deployments[0].versions[0].version_id === PRIOR &&
      active.deployments[0].versions[0].percentage === 100, 'ACTIVE_DRIFT');
    must(versions.items?.[0]?.id === PRIOR, 'LATEST_DRIFT');
    settings(cfg);
    return cfg;
  }
  const scratch = join(process.env.RUNNER_TEMP,'owner347-inactive');
  const pem = join(scratch,'transport.pem');
  if (process.argv[2] === 'prepare') {
    await verifyBaseline();
    mkdirSync(scratch,{mode:0o700});
    const transport = generateKeyPairSync('rsa',{modulusLength:3072});
    const transportPub = transport.publicKey.export({type:'spki',format:'der'}).toString('base64');
    writeFileSync(pem,transport.privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600,flag:'wx'});
    writeFileSync(join(scratch,'challenge.json'),JSON.stringify({run,commit,spki:transportPub,offer:offer.begin_sha256}),{mode:0o600,flag:'wx'});
    return;
  }
  must(process.argv[2]==='upload', 'RUN_MODE');
  const url = 'https://raw.githubusercontent.com/' + repo + '/refs/heads/owner347-capsule-' + run + '/capsule.json';
  let cipher;
  for (let check=0; check<52 && now()<offer.expires_at; check++) {
    const response=await fetch(url+'?attempt='+check,{redirect:'error',signal:AbortSignal.timeout(8000)});
    if (response.status === 200) { cipher=JSON.parse(await body(response,1200000)); break; }
    must(response.status === 404,'CAPSULE_HTTP');
    await response.body?.cancel();
    await new Promise(resolve=>setTimeout(resolve,3000));
  }
  must(cipher && keys(cipher)==='ciphertext,iv,key,tag', 'CAPSULE_MISSING');
  const aes=privateDecrypt({key:readFileSync(pem),padding:constants.RSA_PKCS1_OAEP_PADDING,oaepHash:'sha256'},Buffer.from(cipher.key,'base64'));
  unlinkSync(pem);
  const iv=Buffer.from(cipher.iv,'base64'),tag=Buffer.from(cipher.tag,'base64');
  must(aes.length===32 && iv.length===12 && tag.length===16,'CAPSULE_FORMAT');
  const decipher=createDecipheriv('aes-256-gcm',aes,iv);
  decipher.setAAD(aad); decipher.setAuthTag(tag);
  const code=Buffer.concat([decipher.update(Buffer.from(cipher.ciphertext,'base64')),decipher.final()]);
  must(code.length===666042 && sha(code)===CODE, 'MODULE_PIN');
  const cfg=await verifyBaseline(); // Recheck immediately, before inheriting the existing media key.
  must(now()+30 < offer.expires_at,'OFFER_EXPIRED');
  const worker=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const workerPublic=worker.publicKey.export({type:'spki',format:'der'}).toString('base64');
  const salt=Buffer.from(sha(['TL-AUTHORITY-ECDH-v1',ROTATION,CODE,offer.host_public,workerPublic].join('\n')),'hex');
  const shared=diffieHellman({privateKey:worker.privateKey,publicKey:host});
  const derived=role=>Buffer.from(hkdfSync('sha256',shared,salt,'TL-AUTHORITY-ECDH-KEY-v1/'+role,32));
  const link=derived('link'),bridge=derived('bridge');
  must(!link.equals(bridge),'AUTHORITY_KEY_SEPARATION');
  const proof=(role,key)=>hmac(key,'TL-AUTHORITY-ECDH-PROOF-v1\n'+role+'\n'+salt.toString('hex'));
  const plain=(name,text)=>({type:'plain_text',name,text});
  const metadata={main_module:'worker.mjs',compatibility_date:cfg.compatibility_date,bindings:[
    {type:'inherit',name:'MEDIA_KEK_HEX'},
    {type:'r2_bucket',name:'VIDEOS',bucket_name:'techline-videos'},
    plain('VIDEO_INDEX_SHA256',INDEX),plain('VIDEO_INDEX_EXPECTED_COUNT','355'),
    plain('PARENT_ORIGINS',AUTHORITY + ' https://www.techlineacademy.online'),
    plain('WORKER_PUBLIC_ORIGIN',WORKER_ORIGIN),plain('PLAYBACK_AUTHORITY_ORIGIN',AUTHORITY),
    {type:'secret_text',name:'WEB_LINK_SECRET_V2',text:link.toString('hex')},
    {type:'secret_text',name:'WEB_BRIDGE_SECRET',text:bridge.toString('hex')}
  ]};
  if (Array.isArray(cfg.compatibility_flags)) metadata.compatibility_flags=cfg.compatibility_flags;
  const form=new FormData();
  form.set('metadata',new Blob([JSON.stringify(metadata)],{type:'application/json'}),'metadata.json');
  form.set('worker.mjs',new Blob([code],{type:'application/javascript+module'}),'worker.mjs');
  const uploaded=await api('/versions','POST',form); // Upload only. No deployments POST exists.
  const id=uploaded.id ?? uploaded.version_id;
  must(typeof id==='string' && uuid.test(id) && id!==PRIOR,'UPLOAD_VERSION_ID');
  const receipt={schema:'tl-rotation-finish-v1',rotation_id:ROTATION,candidate_sha256:CODE,
    prior_version:PRIOR,expires_at:offer.expires_at,begin_sha256:offer.begin_sha256,
    inactive_version:id,host_public:offer.host_public,worker_public:workerPublic,
    proofs:{link:proof('link',link),bridge:proof('bridge',bridge)}};
  // This public receipt is emitted once so an accepted POST is never retried on readback errors.
  process.stdout.write('INACTIVE_UPLOAD_ACCEPTED='+id+'\n');
  process.stdout.write('INACTIVE_UNVERIFIED_PUBLIC_TRANSCRIPT='+JSON.stringify(receipt)+'\n');
  const [active,version]=await Promise.all([api('/deployments'),api('/versions/'+id)]);
  must(active.deployments?.[0]?.versions?.length===1 && active.deployments[0].versions[0].version_id===PRIOR &&
    active.deployments[0].versions[0].percentage===100,'ACTIVE_CHANGED_AFTER_UPLOAD');
  must(version.id===id,'VERSION_READBACK');
  const readback=version.resources?.bindings;
  if (Array.isArray(readback)) {
    const actual=new Map(readback.map(binding=>[binding.name,binding]));
    must(actual.size===metadata.bindings.length,'VERSION_BINDING_COUNT');
    for (const binding of metadata.bindings) {
      const found=actual.get(binding.name);
      if (binding.type==='plain_text') must(found?.type==='plain_text' && found.text===binding.text,'VERSION_TEXT_BINDING');
      else if (binding.type==='r2_bucket') must(found?.type==='r2_bucket' && found.bucket_name===binding.bucket_name,'VERSION_R2_BINDING');
      else must(found?.type==='secret_text' || (binding.type==='inherit' && found?.type==='inherit'),'VERSION_SECRET_BINDING');
    }
  } else {
    must(false,'VERSION_BINDINGS_UNAVAILABLE');
  }
  process.stdout.write('INACTIVE_AUTHORITY_RECEIPT='+JSON.stringify(receipt)+'\n');
}

main().catch(error=>{
  const label=typeof error?.message==='string' && /^[A-Z0-9_]{3,100}$/.test(error.message)?error.message:'BOUNDARY_OR_TRANSPORT';
  console.error('OWNER_347_INACTIVE_STOP: '+label);
  process.exitCode=1;
});
