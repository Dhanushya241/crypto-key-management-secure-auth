const crypto = require('node:crypto');
const bcrypt = require('bcryptjs');
const b64 = b => Buffer.from(b).toString('base64url');
const unb64 = s => Buffer.from(s, 'base64url');
function aes256gcmEncrypt(key, plaintext, aad = Buffer.alloc(0)) {
  if (!Buffer.isBuffer(key) || key.length !== 32) throw new Error('AES-256-GCM requires exactly 32 key bytes');
  const iv = crypto.randomBytes(12), cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad); const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { iv: b64(iv), ciphertext: b64(Buffer.concat([ciphertext, cipher.getAuthTag()])), aad: b64(aad) };
}
function aes256gcmDecrypt(key, envelope) {
  if (!Buffer.isBuffer(key) || key.length !== 32) throw new Error('AES-256-GCM requires exactly 32 key bytes');
  const iv=unb64(envelope.iv), packed=unb64(envelope.ciphertext), aad=unb64(envelope.aad || '');
  if (iv.length !== 12 || packed.length < 16) throw new Error('invalid GCM envelope');
  const decipher=crypto.createDecipheriv('aes-256-gcm',key,iv); decipher.setAAD(aad); decipher.setAuthTag(packed.subarray(-16));
  return Buffer.concat([decipher.update(packed.subarray(0,-16)),decipher.final()]);
}
function generateRsaKeyPair() { return crypto.generateKeyPairSync('rsa',{modulusLength:2048,publicKeyEncoding:{type:'spki',format:'pem'},privateKeyEncoding:{type:'pkcs8',format:'pem'}}); }
function rsaSign(privateKey, message) { return crypto.sign('sha256',message,{key:privateKey,padding:crypto.constants.RSA_PKCS1_PSS_PADDING,saltLength:32}).toString('base64url'); }
function rsaVerify(publicKey,message,signature) { try { return crypto.verify('sha256',message,{key:publicKey,padding:crypto.constants.RSA_PKCS1_PSS_PADDING,saltLength:32},unb64(signature)); } catch { return false; } }
function hmacSha256(key,message) { return crypto.createHmac('sha256',key).update(message).digest('hex'); }
function verifyHmac(key,message,expectedHex) { const actual=Buffer.from(hmacSha256(key,message),'hex'), expected=Buffer.from(expectedHex,'hex'); return actual.length===expected.length && crypto.timingSafeEqual(actual,expected); }
function hashPassword(password, rounds=12) { if(rounds<10||rounds>16) throw new Error('bcrypt rounds must be between 10 and 16'); return bcrypt.hashSync(password,rounds); }
function verifyPassword(password, hash) { try { return bcrypt.compareSync(password,hash); } catch { return false; } }
module.exports={aes256gcmEncrypt,aes256gcmDecrypt,generateRsaKeyPair,rsaSign,rsaVerify,hmacSha256,verifyHmac,hashPassword,verifyPassword};
