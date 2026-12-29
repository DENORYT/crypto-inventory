const nonce = Math.random();
const digest = crypto.createHash('md5').update(String(nonce)).digest('hex');

module.exports = { digest };
