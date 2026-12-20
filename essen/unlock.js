'use strict';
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
  // A tab may outlive a password rotation. Revalidate on every attempt.
  const res=await fetch('inhalt.bin?v='+Date.now(),{credentials:'omit',cache:'no-store'});
  if(!res.ok)throw Error('load');
  const bytes=new Uint8Array(await res.arrayBuffer());
  const cryptoAPI=window.crypto.subtle;
  const secret=await cryptoAPI.importKey('raw',new TextEncoder().encode(password),'PBKDF2',false,['deriveKey']);
  const derive=salt=>cryptoAPI.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:600000},secret,{name:'AES-GCM',length:256},false,['decrypt','encrypt']);
  const key=await derive(bytes.slice(0,16));
  const data=await cryptoAPI.decrypt({name:'AES-GCM',iv:bytes.slice(16,28)},key,bytes.slice(28));
  const notesKey=await derive(new TextEncoder().encode('becci.life/essen/workbook/notes/v1'));
  const url=URL.createObjectURL(new Blob([data],{type:'text/javascript'}));
  try {
    const app=await import(url);
    input.value='';
    await app.start(notesKey);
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
