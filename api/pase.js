// R94 · El pase de la puerta (función de Vercel, sin dependencias).
// La página de ingreso lo pide antes de cada paso y Apps Script lo comprueba
// (_segLeerPase en SEGURIDAD.gs). Va firmado con PASE_SECRETO, que solo está en
// las variables de entorno de Vercel y en las Script Properties: nunca aquí.
//
// Una copia de la página en otro dominio no lo consigue: el navegador pone Origin
// y Sec-Fetch-Site (el código de la página no puede cambiarlos) y esta respuesta
// no lleva CORS, así que tampoco la podría leer.
const crypto = require('crypto');

const OFICIALES = ['lcdgroup.vercel.app'];
const VIGENCIA_MS = 2 * 60 * 1000;

function firmar(secreto, pais, ahora) {
  const cc = /^[A-Z]{2}$/.test(pais || '') ? pais : 'XX';
  const texto = 'v1.' + ((ahora || Date.now()) + VIGENCIA_MS) + '.' + crypto.randomBytes(18).toString('base64url') + '.' + cc;
  return texto + '.' + crypto.createHmac('sha256', secreto).update(texto, 'utf8').digest('base64url');
}

function esOficial(h) {
  const host = String(h.host || '').toLowerCase();
  const sitio = h['sec-fetch-site'];
  return OFICIALES.includes(host) && h.origin === 'https://' + host && (!sitio || sitio === 'same-origin');
}

module.exports = function (req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  const fin = (codigo, cuerpo) => { res.statusCode = codigo; res.end(JSON.stringify(cuerpo)); };
  if (req.method !== 'POST') return fin(405, { error: 'método no permitido' });
  if (!esOficial(req.headers)) return fin(403, { error: 'no disponible' });
  const secreto = process.env.PASE_SECRETO || '';
  if (secreto.length < 32) return fin(503, { error: 'sin configurar' });
  fin(200, { pase: firmar(secreto, req.headers['x-vercel-ip-country']) });
};
module.exports.firmar = firmar;
module.exports.esOficial = esOficial;
