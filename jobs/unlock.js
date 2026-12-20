'use strict';
// Same door as becci.life/essen: PBKDF2-SHA256 (600000) -> AES-256-GCM, file = salt(16) iv(12) data+tag.
// The decrypted data is: u32 length, the start module (JavaScript), then the packed Cockpit.
// After that the start module derives the notes key from the same password (start.js, notizSchluessel).
const form=document.querySelector('#door form');
const input=document.querySelector('#pw');
const reveal=document.querySelector('#reveal');
const submit=document.querySelector('#open');
const message=document.querySelector('#msg');
reveal.onclick=()=>{
  const show=input.type==='password';
  input.type=show?'text':'password';
  reveal.textContent=show?'Verbergen':'Anzeigen';
};
async function unlock(password){
  // A tab may outlive a password rotation or a new data export. Revalidate on every attempt.
  const res=await fetch('inhalt.bin?v='+Date.now(),{credentials:'omit',cache:'no-store'});
  if(!res.ok)throw Error('load');
  const bytes=new Uint8Array(await res.arrayBuffer());
  const cryptoAPI=window.crypto.subtle;
  const secret=await cryptoAPI.importKey('raw',new TextEncoder().encode(password),'PBKDF2',false,['deriveKey']);
  const key=await cryptoAPI.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:bytes.slice(0,16),iterations:600000},secret,{name:'AES-GCM',length:256},false,['decrypt']);
  const data=new Uint8Array(await cryptoAPI.decrypt({name:'AES-GCM',iv:bytes.slice(16,28)},key,bytes.slice(28)));
  const n=new DataView(data.buffer).getUint32(0);
  const url=URL.createObjectURL(new Blob([data.subarray(4,4+n)],{type:'text/javascript'}));
  try {
    const app=await import(url);
    input.value='';
    // Notes: own key and token from the same password (separate salt), computed while the Cockpit loads.
    const keys=app.notizSchluessel?app.notizSchluessel(password):null;
    if(keys)keys.catch(()=>{});
    await app.start(data.subarray(4+n),keys);
  } finally {URL.revokeObjectURL(url)}
}
form.onsubmit=async e=>{
  e.preventDefault();
  if(submit.disabled)return;
  submit.disabled=true;
  message.textContent='Wird geöffnet …';
  try{await unlock(input.value.trim())}
  catch(err){
    message.textContent=err.name==='OperationError'?'Das Passwort stimmt nicht. Bitte versuche es erneut.':'Laden fehlgeschlagen. Bitte lade die Seite neu.';
    submit.disabled=false;
    input.focus();
  }
};
window.addEventListener('pagehide',()=>{input.value='';if(!form.isConnected)document.body.replaceChildren()});
window.addEventListener('pageshow',e=>{if(e.persisted&&!form.isConnected)location.reload()});
