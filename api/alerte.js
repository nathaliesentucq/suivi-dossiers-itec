// Service d'alerte par mail du site « Suivi dossiers I-Tec » (fonction Vercel).
// Reçoit un incident envoyé par le site et l'envoie par mail via Resend (https://resend.com).
//
// À configurer UNE FOIS dans Vercel (Settings → Environment Variables) :
//   RESEND_API_KEY = la clé secrète Resend (commence par « re_ »)
//   ALERT_TO       = l'adresse qui doit recevoir les alertes
//   ALERT_FROM     = (facultatif) expéditeur, par défaut « I-TEC Suivi <onboarding@resend.dev> »
//   SUPABASE_URL, SUPABASE_ANON_KEY = adresse et clé publique de ton projet Supabase : elles servent à
//                    vérifier que l'appel vient d'une personne CONNECTÉE (sinon n'importe qui pourrait
//                    faire envoyer des mails). Sans elles, seule l'origine du site est contrôlée.
// Aucune clé n'est écrite dans ce fichier.

const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const clip = (s, n) => String(s == null ? '' : s).slice(0, n);

module.exports = async (req, res) => {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Méthode non autorisée' });

  const key = process.env.RESEND_API_KEY;
  const to = process.env.ALERT_TO;
  if (!key || !to) return res.status(503).json({ error: 'Alerte mail non configurée (variables RESEND_API_KEY / ALERT_TO manquantes)' });

  // Seul le site lui-même peut appeler ce service
  const origin = req.headers.origin || '';
  const host = req.headers.host || '';
  if (origin && !origin.includes(host)) return res.status(403).json({ error: 'Origine refusée' });

  // Seule une personne connectée au site peut déclencher un mail
  if (process.env.SUPABASE_URL && process.env.SUPABASE_ANON_KEY) {
    const auth = req.headers.authorization || '';
    if (!/^Bearer .{20,}/.test(auth)) return res.status(401).json({ error: 'Connexion requise' });
    try {
      const u = await fetch(process.env.SUPABASE_URL.replace(/\/$/, '') + '/auth/v1/user', {
        headers: { apikey: process.env.SUPABASE_ANON_KEY, Authorization: auth },
      });
      if (!u.ok) return res.status(401).json({ error: 'Connexion invalide' });
    } catch (e) { return res.status(502).json({ error: 'Vérification impossible' }); }
  }

  let b = req.body;
  if (typeof b === 'string') { try { b = JSON.parse(b); } catch (e) { b = null; } }
  if (!b || typeof b !== 'object') return res.status(400).json({ error: 'Corps invalide' });

  const niveau = b.niveau === 'error' ? 'INCIDENT' : 'Alerte';
  const titre = clip(b.titre, 200);
  const subject = `[I-TEC Suivi] ${niveau} — ${titre}`;

  const lignes = [
    ['Numéro', b.id], ['Quand', b.quand], ['Page', b.page], ['Action', b.action], ['Dossier', b.dossier],
    ['En clair', b.naturel], ['Détail technique', b.technique],
    ['Dossiers affichés', b.nbDossiers], ['Modifications non enregistrées', b.nonEnregistres], ['Version du site', b.version],
  ].filter(([, v]) => v !== undefined && v !== '' && v !== null);

  const html = `<div style="font-family:Arial,sans-serif;max-width:760px">
    <h2 style="color:#B23A3A">${esc(niveau)} — ${esc(titre)}</h2>
    <table style="border-collapse:collapse;width:100%">${lignes.map(([k, v]) =>
      `<tr><td style="border:1px solid #ccd;padding:6px;background:#f3f5f9;width:200px"><b>${esc(k)}</b></td><td style="border:1px solid #ccd;padding:6px">${esc(clip(v, 1500))}</td></tr>`).join('')}</table>
    <h3>Dernières lignes du journal</h3>
    <pre style="background:#f3f5f9;padding:10px;white-space:pre-wrap;font-size:12px">${esc(clip(b.journal, 5000))}</pre>
    <p style="color:#667;font-size:12px">Le rapport d'incident complet est enregistré dans le site (menu « Sécurité &amp; journal ») et, si le dossier de sauvegarde du PC est activé, dans le dossier « Incidents ».</p></div>`;
  const text = lignes.map(([k, v]) => `${k} : ${clip(v, 1500)}`).join('\n') + '\n\nJournal :\n' + clip(b.journal, 5000);

  try {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: process.env.ALERT_FROM || 'I-TEC Suivi <onboarding@resend.dev>', to: [to], subject, html, text }),
    });
    if (!r.ok) return res.status(502).json({ error: 'Le service mail a refusé l\'envoi (HTTP ' + r.status + ')' });
    return res.status(200).json({ ok: true });
  } catch (e) {
    return res.status(502).json({ error: 'Service mail injoignable' });
  }
};
