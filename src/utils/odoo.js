// Connexion à Odoo via l'API JSON/2 (endpoint moderne /json/2/<model>/<method>,
// authentification par clé API en Bearer token) — PAS l'ancien /jsonrpc
// avec common.login : ce dernier est en cours de suppression par Odoo
// (les sources officielles divergent sur la date exacte — quelque part
// entre fin 2026 et 2028 selon la version et l'hébergement — mais la
// direction est claire), en plus de n'avoir jamais été vérifié sur ce
// compte contrairement à /json/2/.
//
// Variables d'environnement requises (à définir sur Render, jamais en dur
// dans le code) :
//   ODOO_URL      — ex. https://votrebase.odoo.com (sans slash final)
//   ODOO_DB       — nom de la base (utile si plusieurs bases sur le même domaine)
//   ODOO_API_KEY  — clé API personnelle, générée depuis Odoo → Mon profil
//                   → Sécurité du compte → Nouvelle clé API
//
// IMPORTANT — lecture vs écriture :
// Le format ci-dessous (arguments nommés à plat dans le corps JSON, ex.
// { domain: [...], fields: [...] }) est confirmé pour les appels de
// LECTURE (search_read, search_count, read...).
// Pour CREATE, confirmé directement depuis la page /doc de l'instance
// réelle (pas une supposition) : le corps attend { vals_list: [ {...} ] }
// — une LISTE de dictionnaires, même pour créer un seul enregistrement
// (convention Odoo : create() peut créer plusieurs enregistrements d'un
// coup). La méthode renvoie la liste des ids créés, ex. [42].
// Pour WRITE (modifier des enregistrements existants), la doc générale
// JSON-2 indique un paramètre universel "ids" en plus des arguments
// propres à la méthode — donc { ids: [42], vals: {...} }, non encore
// vérifié en conditions réelles à ce stade.

// Odoo renvoie `false` (jamais null/undefined) pour un champ non
// renseigné — convention historique de son ORM Python. SQLite ne sait
// lier que nombres/chaînes/bigints/buffers/null : transmettre un `false`
// Odoo tel quel à une requête déclenche "SQLite3 can only bind numbers,
// strings, bigints, buffers, and null". Toute valeur lue depuis Odoo et
// destinée à être stockée localement doit passer par ici avant.
function odooFalseToNull(value) {
  return value === false ? null : value;
}

function isOdooConfigured() {
  return !!(process.env.ODOO_URL && process.env.ODOO_API_KEY);
}

/**
 * Appelle une méthode du modèle Odoo donné. `params` est un objet plat
 * d'arguments NOMMÉS correspondant exactement à ce que la méthode Odoo
 * attend (ex. { domain, fields, limit } pour search_read).
 */
async function odooCall(model, method, params = {}) {
  if (!isOdooConfigured()) {
    throw new Error('Odoo non configuré (ODOO_URL / ODOO_API_KEY manquants).');
  }
  const url = `${process.env.ODOO_URL}/json/2/${model}/${method}`;
  const headers = {
    Authorization: `Bearer ${process.env.ODOO_API_KEY}`,
    'Content-Type': 'application/json; charset=utf-8',
  };
  if (process.env.ODOO_DB) headers['X-Odoo-Database'] = process.env.ODOO_DB;

  const res = await fetch(url, { method: 'POST', headers, body: JSON.stringify(params) });
  const text = await res.text();
  let data;
  try { data = JSON.parse(text); } catch { data = text; }
  if (!res.ok) {
    throw new Error(`Odoo ${model}.${method} a échoué (${res.status}) : ${typeof data === 'string' ? data : JSON.stringify(data)}`);
  }
  return data;
}

/**
 * Trouve ou crée le res.partner correspondant à un client, et le tient à
 * jour avec les dernières informations connues (SIRET, TVA, adresse de
 * facturation). Recherche d'abord par email (idempotent : un ré-essai
 * après un problème réseau ne crée jamais de doublon). Retourne l'id
 * Odoo du partenaire.
 *
 * Note sur `vat` vs `siret` : `vat` (n° de TVA intracommunautaire) est un
 * champ standard Odoo, présent sur toute installation. `siret` est ajouté
 * par la localisation française (l10n_fr) — s'il n'est pas installée sur
 * cette instance, Odoo renverra une erreur explicite sur ce champ précis
 * plutôt que d'échouer silencieusement.
 */
async function findOrCreateOdooPartner(client) {
  const vals = {
    name: client.societe,
    email: client.email,
    phone: client.tel,
    street: client.adresse_facturation || client.adresse,
    is_company: true,
    vat: client.tva_number || false,
    siret: client.siret || false,
  };

  const existing = await odooCall('res.partner', 'search_read', {
    domain: [['email', '=', client.email]],
    fields: ['id'],
    limit: 1,
  });

  if (Array.isArray(existing) && existing.length > 0) {
    const partnerId = existing[0].id;
    await odooCall('res.partner', 'write', { ids: [partnerId], vals });
    return partnerId;
  }

  const created = await odooCall('res.partner', 'create', { vals_list: [vals] });
  // create renvoie une liste d'ids (ex. [42]), même pour un seul enregistrement.
  return created[0];
}

/**
 * Trouve ou crée le product.product correspondant à un article du
 * catalogue. Recherche par default_code = code Sage (idempotent, comme
 * pour les partenaires). Retourne l'id Odoo du produit.
 *
 * Note : le champ déterminant le type "service" (sans suivi de stock)
 * a changé de nom selon les versions d'Odoo (`type` historiquement,
 * `detailed_type` sur certaines versions intermédiaires). Non vérifié sur
 * cette instance précise — en cas d'erreur explicite sur ce champ, c'est
 * le premier point à corriger.
 */
async function findOrCreateOdooProduct(article) {
  const existing = await odooCall('product.product', 'search_read', {
    domain: [['default_code', '=', article.sageCode]],
    fields: ['id'],
    limit: 1,
  });
  if (Array.isArray(existing) && existing.length > 0) {
    return existing[0].id;
  }
  const created = await odooCall('product.product', 'create', {
    vals_list: [{
      name: article.name,
      default_code: article.sageCode,
      type: 'service',
      sale_ok: true,
    }],
  });
  return created[0];
}

/**
 * Liste les taxes de VENTE disponibles côté Odoo (account.tax, type_tax_use
 * = 'sale') — sert à peupler un sélecteur côté admin pour choisir l'ODOO_TAX_ID
 * sans avoir à le chercher manuellement dans l'interface Odoo.
 */
async function listSaleTaxes() {
  return odooCall('account.tax', 'search_read', {
    domain: [['type_tax_use', '=', 'sale']],
    fields: ['id', 'name', 'amount'],
  });
}

/**
 * Trouve ou crée un produit "générique" utilisé UNIQUEMENT pour les
 * lignes de facture en mode "une ligne par BL" (un montant total, sans
 * article précis associé). Sans ça, Odoo exigerait soit un product_id,
 * soit un account_id explicite que nous n'avons aucun moyen de connaître
 * depuis ce système — ce produit dédié règle le problème proprement.
 */
async function findOrCreateGenericServiceProduct() {
  const code = 'SERVICE-BL-GROUPE';
  const existing = await odooCall('product.product', 'search_read', {
    domain: [['default_code', '=', code]],
    fields: ['id'],
    limit: 1,
  });
  if (Array.isArray(existing) && existing.length > 0) return existing[0].id;
  const created = await odooCall('product.product', 'create', {
    vals_list: [{ name: 'Prestation de blanchisserie (facturation groupée par BL)', default_code: code, type: 'service', sale_ok: true }],
  });
  return created[0];
}

/**
 * Crée une facture BROUILLON dans Odoo (jamais validée/postée
 * automatiquement — reste modifiable et supprimable tant qu'elle n'est
 * pas confirmée dans Odoo lui-même). `lines` est déjà construit (voir
 * buildInvoiceLines côté routes/admin.js selon le niveau de détail
 * choisi) : [{ isSection, name, productId?, quantity?, priceUnit? }].
 *
 * Format des invoice_line_ids non vérifié à 100% sur cette instance : la
 * syntaxe [0, 0, {...}] ("créer une ligne liée") est LA convention Odoo
 * historique et stable pour les champs one2many, mais n'a pas été
 * spécifiquement testée via l'API JSON-2 avant ce premier essai réel.
 */
async function createDraftInvoice({ partnerId, taxId, ref, invoiceDate, lines }) {
  let sequence = 10;
  const invoiceLineIds = lines.map(line => {
    if (line.isSection) {
      return [0, 0, { display_type: 'line_section', name: line.name, sequence: sequence++ }];
    }
    return [0, 0, {
      sequence: sequence++,
      product_id: line.productId,
      name: line.name,
      quantity: line.quantity,
      price_unit: line.priceUnit,
      tax_ids: taxId ? [[6, 0, [taxId]]] : undefined,
    }];
  });

  const created = await odooCall('account.move', 'create', {
    vals_list: [{
      move_type: 'out_invoice',
      partner_id: partnerId,
      invoice_date: invoiceDate,
      ref,
      invoice_line_ids: invoiceLineIds,
    }],
  });
  const moveId = created[0];

  const [move] = await odooCall('account.move', 'read', { ids: [moveId], fields: ['amount_untaxed', 'name'] });
  // Sur une facture encore en BROUILLON, "name" (le numéro séquentiel)
  // n'est pas encore attribué — Odoo renvoie `false`, pas null, d'où le
  // passage par odooFalseToNull avant tout stockage local.
  return {
    odooMoveId: moveId,
    totalHt: odooFalseToNull(move?.amount_untaxed) ?? null,
    odooNumber: odooFalseToNull(move?.name) ?? null,
  };
}

module.exports = {
  odooCall, isOdooConfigured, odooFalseToNull, findOrCreateOdooPartner, findOrCreateOdooProduct,
  findOrCreateGenericServiceProduct, listSaleTaxes, createDraftInvoice,
};
