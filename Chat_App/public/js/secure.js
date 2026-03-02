const Secure = (function(){

  const enc = new TextEncoder();
  const dec = new TextDecoder();

  /* =========================
     KEY GENERATION
  ==========================*/
  async function generateKeyPair() {
    const keyPair = await crypto.subtle.generateKey(
      {
        name: "RSA-OAEP",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1,0,1]),
        hash: "SHA-256"
      },
      true,
      ["encrypt","decrypt"]
    );

    const pub = await crypto.subtle.exportKey("spki", keyPair.publicKey);
    const priv = await crypto.subtle.exportKey("pkcs8", keyPair.privateKey);

    return {
      publicKey: btoa(String.fromCharCode(...new Uint8Array(pub))),
      privateKey: btoa(String.fromCharCode(...new Uint8Array(priv)))
    };
  }

  /* =========================
     PASSWORD PROTECTION
  ==========================*/
  async function derivePasswordKey(password) {
    const baseKey = await crypto.subtle.importKey(
      "raw",
      enc.encode(password),
      "PBKDF2",
      false,
      ["deriveKey"]
    );

    return crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: enc.encode("secure-salt"),
        iterations: 100000,
        hash: "SHA-256"
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt","decrypt"]
    );
  }

  async function encryptPrivateKey(privateKeyB64, password) {
    const key = await derivePasswordKey(password);
    const iv = crypto.getRandomValues(new Uint8Array(12));

    const encrypted = await crypto.subtle.encrypt(
      { name:"AES-GCM", iv },
      key,
      enc.encode(privateKeyB64)
    );

    return {
      iv: btoa(String.fromCharCode(...iv)),
      data: btoa(String.fromCharCode(...new Uint8Array(encrypted)))
    };
  }

  async function decryptPrivateKey(encryptedObj, password) {
    try {
      const key = await derivePasswordKey(password);

      const decrypted = await crypto.subtle.decrypt(
        {
          name:"AES-GCM",
          iv: Uint8Array.from(atob(encryptedObj.iv), c=>c.charCodeAt(0))
        },
        key,
        Uint8Array.from(atob(encryptedObj.data), c=>c.charCodeAt(0))
      );

      return dec.decode(decrypted);
    } catch {
      throw new Error("INVALID_PASSWORD");
    }
  }

  /* =========================
     HYBRID ENCRYPTION
  ==========================*/
  async function encryptHybrid(publicKeyB64, message) {

    const publicKey = await crypto.subtle.importKey(
      "spki",
      Uint8Array.from(atob(publicKeyB64), c=>c.charCodeAt(0)),
      { name:"RSA-OAEP", hash:"SHA-256" },
      false,
      ["encrypt"]
    );

    const aesKey = await crypto.subtle.generateKey(
      { name:"AES-GCM", length:256 },
      true,
      ["encrypt","decrypt"]
    );

    const iv = crypto.getRandomValues(new Uint8Array(12));

    const cipherText = await crypto.subtle.encrypt(
      { name:"AES-GCM", iv },
      aesKey,
      enc.encode(message)
    );

    const rawAes = await crypto.subtle.exportKey("raw", aesKey);

    const encryptedKey = await crypto.subtle.encrypt(
      { name:"RSA-OAEP" },
      publicKey,
      rawAes
    );

    return {
      encryptedKey: btoa(String.fromCharCode(...new Uint8Array(encryptedKey))),
      iv: btoa(String.fromCharCode(...iv)),
      cipherText: btoa(String.fromCharCode(...new Uint8Array(cipherText)))
    };
  }

  async function decryptHybrid(privateKeyB64, payload) {

    const privateKey = await crypto.subtle.importKey(
      "pkcs8",
      Uint8Array.from(atob(privateKeyB64), c=>c.charCodeAt(0)),
      { name:"RSA-OAEP", hash:"SHA-256" },
      false,
      ["decrypt"]
    );

    const rawAes = await crypto.subtle.decrypt(
      { name:"RSA-OAEP" },
      privateKey,
      Uint8Array.from(atob(payload.encryptedKey), c=>c.charCodeAt(0))
    );

    const aesKey = await crypto.subtle.importKey(
      "raw",
      rawAes,
      { name:"AES-GCM" },
      false,
      ["decrypt"]
    );

    const decrypted = await crypto.subtle.decrypt(
      {
        name:"AES-GCM",
        iv: Uint8Array.from(atob(payload.iv), c=>c.charCodeAt(0))
      },
      aesKey,
      Uint8Array.from(atob(payload.cipherText), c=>c.charCodeAt(0))
    );

    return dec.decode(decrypted);
  }

  return {
    generateKeyPair,
    encryptPrivateKey,
    decryptPrivateKey,
    encryptHybrid,
    decryptHybrid
  };

})();