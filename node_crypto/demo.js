const c=require('./crypto_utils'), crypto=require('node:crypto');
const key=crypto.randomBytes(32), env=c.aes256gcmEncrypt(key,Buffer.from('secret payload'),Buffer.from('record:v1'));
console.log('AES-GCM round trip:',c.aes256gcmDecrypt(key,env).toString());
const kp=c.generateRsaKeyPair(), sig=c.rsaSign(kp.privateKey,Buffer.from('signed message'));
console.log('RSA-PSS verified:',c.rsaVerify(kp.publicKey,Buffer.from('signed message'),sig));
const mac=c.hmacSha256(crypto.randomBytes(32),Buffer.from('message')); console.log('HMAC length:',mac.length,'hex chars');
const ph=c.hashPassword('correct horse battery staple'); console.log('bcrypt verified:',c.verifyPassword('correct horse battery staple',ph));
