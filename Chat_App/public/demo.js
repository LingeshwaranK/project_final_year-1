// Demo page behavior (extracted from inline script)
(async ()=>{
  // helper utilities
  function arrayBufferToBase64(ab) { const b = new Uint8Array(ab); let s = ''; for (let i=0;i<b.byteLength;i+=0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i+0x8000)); return btoa(s); }
  function base64ToArrayBuffer(b64) { const s = atob(b64); const ab = new Uint8Array(s.length); for (let i=0;i<s.length;i++) ab[i]=s.charCodeAt(i); return ab.buffer; }

  // UI helpers
  function showToast(text, timeout=2600) {
    const cont = document.getElementById('toasts'); if (!cont) return;
    const t = document.createElement('div'); t.className='toast'; t.textContent = text; cont.appendChild(t);
    requestAnimationFrame(()=> t.classList.add('show'));
    setTimeout(()=>{ t.classList.remove('show'); setTimeout(()=>t.remove(),300); }, timeout);
  }
  function setStatus(s){ const el=document.getElementById('statusDemo'); if(el) el.textContent=s; }

  // wait for DOM ready
  window.addEventListener('load', async ()=>{
    const gen = document.getElementById('genKeys');
    const pub = document.getElementById('pubKey');
    const priv = document.getElementById('privKey');
    const exportBtn = document.getElementById('exportKeys');
    const fileInput = document.getElementById('fileInputDemo');
    const fileName = document.getElementById('fileName');
    const txt = document.getElementById('txtDemo');
    const useSecretFile = document.getElementById('useSecretFile');
    const secretFile = document.getElementById('secretFile');
    const secretFileName = document.getElementById('secretFileName');
    const pass = document.getElementById('passDemo');
    const mode = document.getElementById('modeDemo');
    const embedBtn = document.getElementById('embedBtnDemo');
    const decryptBtn = document.getElementById('decryptBtnDemo');
    const outWrap = document.getElementById('outWrap');
    const decryptedOut = document.getElementById('decryptedOut');
    const downloadResult = document.getElementById('downloadResult');

    let currentImageDataUrl = null;
    let lastMessageId = '';
    let lastPayloadJson = null;
    let keypair = { publicKey: null, privateKey: null };

    // generate keys
    gen && gen.addEventListener('click', async ()=>{
      setStatus('Generating keys...'); showToast('Generating keys...');
      const kp = await Secure.generateKeyPair();
      keypair.publicKey = kp.publicKey; keypair.privateKey = kp.privateKey;
      if (pub) pub.textContent = kp.publicKey; if (priv) priv.textContent = kp.privateKey;
      localStorage.setItem('demo_pub', kp.publicKey); localStorage.setItem('demo_priv', kp.privateKey);
      setStatus('Keys generated'); showToast('Keys generated');
    });

    // restore if present
    const storedPub = localStorage.getItem('demo_pub');
    const storedPriv = localStorage.getItem('demo_priv');
    if (storedPub && storedPriv) { if(pub) pub.textContent = storedPub; if(priv) priv.textContent = storedPriv; keypair.publicKey = storedPub; keypair.privateKey = storedPriv; }

    exportBtn && exportBtn.addEventListener('click', ()=>{
      if (!keypair.publicKey) return alert('No keys');
      const blob = new Blob([`PUBLIC:\n${keypair.publicKey}\n\nPRIVATE:\n${keypair.privateKey}`], {type:'text/plain'});
      const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'stego-keys.txt'; a.click();
    });

    fileInput && fileInput.addEventListener('change', ()=>{
      const f = fileInput.files[0];
      if (!f) { fileName.textContent = '' ; return; }
      fileName.textContent = f.name;
    });

    secretFile && secretFile.addEventListener('change', ()=>{
      const f = secretFile.files[0];
      if (!f) { secretFileName.textContent = ''; return; }
      secretFileName.textContent = `${f.name} (${Math.round(f.size/1024)} KB)`;
    });

    async function deriveKeyFromPass(pass, salt) {
      const pw = new TextEncoder().encode(pass);
      const s = salt ? base64ToArrayBuffer(salt) : crypto.getRandomValues(new Uint8Array(16)).buffer;
      const baseKey = await crypto.subtle.importKey('raw', pw, 'PBKDF2', false, ['deriveBits','deriveKey']);
      const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: s, iterations: 150000, hash: 'SHA-256' }, baseKey, { name: 'AES-GCM', length: 256 }, true, ['encrypt','decrypt']);
      const raw = await crypto.subtle.exportKey('raw', key);
      return { key, raw: arrayBufferToBase64(raw), salt: arrayBufferToBase64(s) };
    }

    async function encryptWithPass(pass, plaintext) {
      const { key, raw, salt } = await deriveKeyFromPass(pass);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const enc = new TextEncoder().encode(plaintext);
      const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc);
      return { salt, iv: arrayBufferToBase64(iv.buffer), cipher: arrayBufferToBase64(cipher) };
    }

    async function decryptWithPass(pass, payload) {
      const s = base64ToArrayBuffer(payload.salt);
      const baseKey = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveBits','deriveKey']);
      const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: s, iterations: 150000, hash: 'SHA-256' }, baseKey, { name: 'AES-GCM', length: 256 }, true, ['encrypt','decrypt']);
      const iv = base64ToArrayBuffer(payload.iv);
      const cipher = base64ToArrayBuffer(payload.cipher);
      const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(iv) }, key, cipher);
      return new TextDecoder().decode(plainBuf);
    }

    embedBtn && embedBtn.addEventListener('click', async ()=>{
      try {
        setStatus('Preparing payload...');
        const message = txt ? txt.value.trim() : '';
        const passphrase = pass ? pass.value : '';
        if (!passphrase) return alert('Please enter a passphrase to secure the payload');

        let payloadObj = null;
        // if embedding a file
        if (useSecretFile && useSecretFile.checked && secretFile.files[0]) {
          const sf = secretFile.files[0];
          const sfData = await new Promise((res, rej) => { const r=new FileReader(); r.onload=()=>res(r.result); r.onerror=rej; r.readAsDataURL(sf); });
          const enc = await encryptWithPass(passphrase, sfData);
          payloadObj = { type: 'file', name: sf.name, salt: enc.salt, iv: enc.iv, cipher: enc.cipher };
        } else {
          if (!message) return alert('Type a secret message');
          const enc = await encryptWithPass(passphrase, message);
          payloadObj = { type: 'text', salt: enc.salt, iv: enc.iv, cipher: enc.cipher };
        }

        const payloadJson = JSON.stringify(payloadObj);
        lastPayloadJson = payloadJson; lastMessageId = `demo-${Date.now()}`;

        // get carrier image (if file selected) else pass null
        let dataUrl = null;
        const f = fileInput && fileInput.files[0];
        if (f) {
          dataUrl = await new Promise((res, rej) => { const r=new FileReader(); r.onload=()=>res(r.result); r.onerror=rej; r.readAsDataURL(f); });
        }

        setStatus('Embedding...'); showToast('Embedding secret into image...');
        const packaged = await Secure.embedCipherInImage(dataUrl, payloadJson, passphrase, lastMessageId, {mode: mode ? mode.value : 'prng', width:800, height:500});
        currentImageDataUrl = packaged;
        if (outWrap) outWrap.innerHTML = `<img id="resultImg" src="${packaged}"/>`;
        setStatus('Embedded — image ready'); showToast('Embedded — image ready');
      } catch(e){ console.error(e); showToast('Embed failed'); alert('Embed failed: '+(e.message||e)); setStatus('Failed'); }
    });

    decryptBtn && decryptBtn.addEventListener('click', async ()=>{
      try {
        if (!currentImageDataUrl) return alert('No result image to extract from');
        setStatus('Extracting...'); showToast('Extracting payload...');
        const passPrompt = prompt('Enter passphrase used to secure this payload:');
        if (passPrompt === null) return;
        let cipherB64 = null;
        try { cipherB64 = await Secure.extractCipherFromImage(currentImageDataUrl, passPrompt || '', lastMessageId, {mode: mode ? mode.value : 'prng'}); } catch(e){ cipherB64 = null; }
        if (!cipherB64) {
          try { cipherB64 = await Secure.extractCipherFromImage(currentImageDataUrl, passPrompt || '', lastMessageId, {mode: 'prng'}); } catch(e){ cipherB64 = null; }
        }
        if (!cipherB64) throw new Error('No embedded payload found');
        let payload = null; try { payload = JSON.parse(cipherB64); } catch(e){ payload = null; }
        if (!payload) { if(decryptedOut) decryptedOut.textContent = cipherB64; setStatus('Shown (raw)'); return; }
        const plain = await decryptWithPass(passPrompt || '', payload);
        if (payload.type === 'file') {
          // plain should be a data URL; download it
          const a = document.createElement('a'); a.href = plain; a.download = payload.name || 'secret.bin'; a.click();
          if(decryptedOut) decryptedOut.textContent = `File downloaded: ${payload.name || 'secret'}`; showToast('Secret file downloaded');
        } else {
          if(decryptedOut) decryptedOut.textContent = plain || '(no message)'; showToast('Message decrypted');
        }
        setStatus('Decrypted');
      } catch(e){ console.error(e); showToast('Decrypt failed'); alert('Decrypt failed: '+(e.message||e)); setStatus('Failed'); }
    });

    downloadResult && downloadResult.addEventListener('click', ()=>{
      if (!currentImageDataUrl) return alert('No image');
      const a = document.createElement('a'); a.href = currentImageDataUrl; a.download = `stego-demo-${Date.now()}.png`; a.click(); showToast('Carrier image downloaded');
    });

    // messages list handling
    const messagesList = document.getElementById('messagesList');
    function addMessageToList(imgDataUrl, payloadJson, msgId) {
      const card = document.createElement('div'); card.style.padding='8px'; card.style.border='1px solid rgba(0,0,0,0.04)'; card.style.borderRadius='8px'; card.style.background='#fff';
      const img = document.createElement('img'); img.src = imgDataUrl; img.style.maxWidth='100%'; img.style.borderRadius='6px'; card.appendChild(img);
      const btnRow = document.createElement('div'); btnRow.style.display='flex'; btnRow.style.gap='8px'; btnRow.style.marginTop='6px';
      const dl = document.createElement('button'); dl.className='btn small'; dl.textContent='Download'; dl.addEventListener('click', ()=>{ const a=document.createElement('a'); a.href=imgDataUrl; a.download=`msg-${Date.now()}.png`; a.click(); });
      const dec = document.createElement('button'); dec.className='btn small'; dec.textContent='Decrypt';
      const out = document.createElement('pre'); out.style.whiteSpace='pre-wrap'; out.style.marginTop='6px'; out.style.display='none';
      dec.addEventListener('click', async ()=>{
        try {
          setStatus('Extracting...');
          const pw = prompt('Enter passphrase to decrypt the message:');
          if (pw === null) return;
          let cipherB64 = null;
          try { cipherB64 = await Secure.extractCipherFromImage(imgDataUrl, pw || '', msgId, {mode: mode ? mode.value : 'prng'}); } catch(e){ cipherB64 = null; }
          if (!cipherB64) {
            try { cipherB64 = await Secure.extractCipherFromImage(imgDataUrl, pw || '', msgId, {mode: 'prng'}); } catch(e){ cipherB64 = null; }
          }
          if (!cipherB64) throw new Error('No embedded payload');
          let payload = null; try { payload = JSON.parse(cipherB64); } catch(e){ payload = null; }
          if (!payload) { out.textContent = cipherB64; out.style.display='block'; setStatus('Shown (raw)'); return; }
          const plain = await decryptWithPass(pw || '', payload);
          if (payload.type === 'file') {
            const a = document.createElement('a'); a.href = plain; a.download = payload.name || 'secret.bin'; a.click();
            out.textContent = `File downloaded: ${payload.name || 'secret'}`;
          } else {
            out.textContent = plain || '(no message)';
            const dl = document.createElement('button'); dl.textContent='Download message'; dl.className='btn small'; dl.style.marginTop='6px';
            dl.addEventListener('click', ()=>{ const blob=new Blob([plain || ''],'text/plain'); const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download=`message-${Date.now()}.txt`; a.click(); });
            card.appendChild(dl);
          }
          out.style.display='block'; setStatus('Decrypted');
        } catch(err){ console.error(err); alert('Decrypt failed: '+(err.message||err)); setStatus('Failed'); }
      });
      btnRow.appendChild(dl); btnRow.appendChild(dec); card.appendChild(btnRow); card.appendChild(out);
      messagesList && messagesList.prepend(card);
    }

    const sendBtn = document.getElementById('sendDemo');
    sendBtn && sendBtn.addEventListener('click', ()=>{
      if (!currentImageDataUrl) return alert('No embedded image to send');
      const id = lastMessageId || `msg-${Date.now()}`;
      addMessageToList(currentImageDataUrl, lastPayloadJson, id);
      setStatus('Sent to Messages');
    });

    // small UI niceties
    const localFileInput = document.getElementById('fileInputDemo');
    const localTxt = document.getElementById('txtDemo');
    const localPass = document.getElementById('passDemo');
    const localDecryptBtn = document.getElementById('decryptBtnDemo');
    function pulse(el){ if(!el) return; el.classList.add('send-anim'); setTimeout(()=>el.classList.remove('send-anim'), 320); }
    function highlight(el){ if(!el) return; el.classList.add('select-highlight'); setTimeout(()=>el.classList.remove('select-highlight'), 700); }
    function focusInput(el){ if(!el) return; el.classList.add('input-focus'); setTimeout(()=>el.classList.remove('input-focus'), 900); }

    localFileInput && localFileInput.addEventListener('change', ()=>{ const f=localFileInput.files[0]; if(!f) return; document.getElementById('fileName').textContent=f.name; highlight(localFileInput); showToast('Carrier image selected'); });
    localTxt && localTxt.addEventListener('input', ()=>{ if(localTxt.value.trim()) highlight(localTxt); });
    localPass && localPass.addEventListener('input', ()=>{ if(localPass.value.trim()) focusInput(localPass); });

    sendBtn && sendBtn.addEventListener('click', ()=>{ pulse(sendBtn); showToast('Sending image...'); });

    // onclick preview for images in message list
    messagesList && messagesList.addEventListener('click', (e)=>{
      const img = e.target.closest('img');
      if (img) {
        const html = `<img src="${img.src}"/>`;
        const modal = document.getElementById('previewModal'); const wrap=document.getElementById('previewInnerWrap'); if(modal&&wrap){ wrap.innerHTML=html; modal.style.display='flex'; }
      }
    });

    localDecryptBtn && localDecryptBtn.addEventListener('click', ()=>{ showToast('Attempting to decrypt...'); });

    // preview modal + toasts markup
    const previewWrap = document.createElement('div'); previewWrap.id='previewModal'; previewWrap.className='preview-modal'; previewWrap.innerHTML = '<div class="preview-inner"><button id="previewClose" class="btn ghost" style="float:right">Close</button><div id="previewInnerWrap"></div></div>';
    document.body.appendChild(previewWrap);
    document.addEventListener('click',(e)=>{ if (e.target && e.target.id === 'previewClose') document.getElementById('previewModal').style.display='none'; });
    const toasts = document.createElement('div'); toasts.id='toasts'; document.body.appendChild(toasts);

  });

})();
