const form = document.getElementById('access');
const input = document.getElementById('pass');
const message = document.getElementById('error');
const button = form.querySelector('button');
let encrypted;

function showError(text) {
  message.textContent = text;
  message.hidden = false;
}
async function getPayload() {
  if (!encrypted) {
    encrypted = fetch('./demo.bin').then(async response => {
      if (!response.ok) throw new Error('Download failed');
      const buffer = new Uint8Array(await response.arrayBuffer());
      if (buffer.byteLength < 45) throw new Error('Invalid payload');
      return buffer;
    }).catch(error => {
      encrypted = undefined;
      throw error;
    });
  }
  return encrypted;
}
function openDemo(payload) {
  const root = document.createElement('div');
  root.id = 'root';
  const css = document.createElement('style');
  css.textContent = payload.css;
  const javascript = URL.createObjectURL(new Blob([payload.javascript], {type:'text/javascript'}));
  const module = document.createElement('script');
  module.type = 'module';
  module.src = javascript;
  module.addEventListener('load',()=>URL.revokeObjectURL(javascript),{once:true});
  document.title = 'אריאל | סטודיו לאירועים';
  document.getElementById('gate-style').remove();
  document.head.append(css);
  document.body.replaceChildren(root,module);
}
form.addEventListener('submit',async event => {
  event.preventDefault();
  message.hidden = true;
  button.disabled = true;
  button.textContent = 'הדמו נפתח…';
  try {
    if (!globalThis.crypto?.subtle) {
      showError('כדי לפתוח את הדמו, פתחו את הקישור בדפדפן מעודכן.');
      return;
    }
    let bytes;
    try { bytes = await getPayload(); }
    catch {
      showError('טעינת הדמו נכשלה. בדקו את החיבור ונסו שוב.');
      return;
    }
    const material = await crypto.subtle.importKey('raw',new TextEncoder().encode(input.value.trim()),'PBKDF2',false,['deriveKey']);
    const key = await crypto.subtle.deriveKey({name:'PBKDF2',salt:bytes.subarray(0,16),iterations:600000,hash:'SHA-256'},material,{name:'AES-GCM',length:256},false,['decrypt']);
    let payload;
    try {
      const data = await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes.subarray(16,28)},key,bytes.subarray(28));
      payload = JSON.parse(new TextDecoder().decode(data));
    } catch {
      showError('סיסמת הגישה שגויה. בדקו את הסיסמה ונסו שוב.');
      input.select();
      return;
    }
    input.value = '';
    openDemo(payload);
  } finally {
    button.disabled = false;
    button.textContent = 'פתיחת הדמו';
  }
});
