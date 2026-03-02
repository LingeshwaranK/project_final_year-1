window.SecureKeys = {};

async function initializeKeys() {

  const existingPub = localStorage.getItem("pub");
  const existingPrivEnc = localStorage.getItem("priv_enc");

  if (existingPub && existingPrivEnc) {
    window.SecureKeys.publicKey = existingPub;
    window.SecureKeys.encryptedPrivateKey = JSON.parse(existingPrivEnc);
    return;
  }

  const password = prompt("Set password to protect your private key:");
  if (!password) return alert("Password required!");

  const kp = await Secure.generateKeyPair();

  const encryptedPriv = await Secure.encryptPrivateKey(
    kp.privateKey,
    password
  );

  window.SecureKeys.publicKey = kp.publicKey;
  window.SecureKeys.encryptedPrivateKey = encryptedPriv;

  localStorage.setItem("pub", kp.publicKey);
  localStorage.setItem("priv_enc", JSON.stringify(encryptedPriv));
}

async function sendMessage() {

  const msg = document.getElementById("message").value;

  const payload = await Secure.encryptHybrid(
    window.SecureKeys.publicKey,
    msg
  );

  localStorage.setItem("lastPayload", JSON.stringify(payload));
  alert("Message encrypted successfully!");
}

async function decryptMessage() {

  const password = document.getElementById("password").value;
  const output = document.getElementById("output");

  try {

    const privateKey = await Secure.decryptPrivateKey(
      window.SecureKeys.encryptedPrivateKey,
      password
    );

    const payload = JSON.parse(localStorage.getItem("lastPayload"));

    const message = await Secure.decryptHybrid(
      privateKey,
      payload
    );

    output.innerText = message;
    output.style.color = "green";

  } catch {

    output.innerText = "Message cannot be decrypted. Invalid key!";
    output.style.color = "red";

  }
}

initializeKeys();