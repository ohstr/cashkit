// Backups (design §10): a versioned JSON of every collection, every
// secret re-sealed under a passphrase (scrypt with NIP-49's parameters, then
// XChaCha20-Poly1305), so a cleared or evicted store loses nothing. The
// format is documented in docs/design.md §10 so cashctl can import it.
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js'
import { scrypt } from '@noble/hashes/scrypt.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { base64 } from '@scure/base'
import { toHex, utf8 } from '../core/index.js'
import { decodeRow, encodeRow } from './codec.js'
import type { Ctx } from './context.js'
import { CashkitError } from './errors.js'
import { COLLECTIONS, LOCAL_ONLY, type Collection, type Rows, type Sealed } from './model.js'

export const BACKUP_FORMAT = 'cashkit-backup'
export const BACKUP_VERSION = 3
const AAD = utf8('cashkit/backup/v1')
const CHECK = 'cashkit backup key check'

/**
 * The secret-bearing fields of each collection: every one is re-sealed, none
 * travels in the clear. A dotted path reaches into a nested object; `[]`
 * applies to every element of an array.
 */
export const SEALED_FIELDS: Readonly<Partial<Record<Collection, readonly string[]>>> = {
  holdings: ['cashSecret', 'throwawayKey'],
  handoffs: ['handoff'],
  connections: ['uri', 'connection', 'secret', 'circle.hubConnection', 'rotation.newSecret'],
  identity: ['priv'],
  pendingJoins: ['connectionSecret', 'hubConnection'],
  pendingCalls: ['authorizer.authorizerKey', 'authorizer.buyerKey', 'outputs[].destination.secret', 'outputs[].destination.key'],
  pendingRecoveries: ['newSecret'],
}

/** The identity a signer-opened wallet records: a pubkey and nothing that could be lost. */
const isBareSigner = (r: { source?: unknown; priv?: unknown }) => r.source === 'signer' && r.priv === undefined

/** Collections that carry value or a way to reach it: what makes a backup stale. */
const VALUE_BEARING: readonly Collection[] = ['holdings', 'handoffs', 'connections', 'identity', 'pendingJoins', 'pendingCalls', 'pendingRecoveries']

/** The collections a backup carries: everything but this store's local ones (device, derived ids, hubs). */
const EXPORTED: readonly Collection[] = COLLECTIONS.filter((c) => !LOCAL_ONLY.includes(c))

/** Applies `f` to every value at a dotted path (with `[]` for arrays) in a copy of `row`. */
async function mapPath(row: Record<string, unknown>, path: string, f: (v: unknown) => Promise<unknown>): Promise<Record<string, unknown>> {
  const [head, ...rest] = path.split('.')
  const arr = head!.endsWith('[]')
  const key = arr ? head!.slice(0, -2) : head!
  const v = row[key]
  if (v === undefined || v === null) return row
  const step = async (x: unknown) => (rest.length === 0 ? f(x) : x !== null && typeof x === 'object' ? mapPath({ ...(x as Record<string, unknown>) }, rest.join('.'), f) : x)
  if (arr) return Array.isArray(v) ? { ...row, [key]: await Promise.all(v.map(step)) } : row
  return { ...row, [key]: await step(v) }
}

export interface BackupFile {
  readonly format: typeof BACKUP_FORMAT
  readonly version: number
  readonly walletId: string
  /** Unix seconds. */
  readonly createdAt: number
  readonly kdf: { readonly name: 'scrypt'; readonly logN: number; readonly r: number; readonly p: number; readonly salt: string }
  /** A known text sealed under the key: tells a wrong passphrase from a damaged file. */
  readonly check: string
  /**
   * The collections' digest sealed under the key (AEAD, base64 nonce‖ciphertext):
   * authenticates the WHOLE backup, so any change to a plaintext field — not
   * only the sealed secrets — is detected on restore.
   */
  readonly mac: string
  /** Rows as the codec writes them (bigint as {"$bigint": "…"}); secrets as { "sealed": "<base64 nonce‖ciphertext>" }. */
  readonly collections: Partial<Record<Collection, unknown[]>>
}

/** The canonical digest the backup MAC authenticates: SHA-256 over the codec's bytes for `collections`. */
function collectionsDigest(collections: Partial<Record<Collection, unknown[]>>): Uint8Array {
  return sha256(utf8(encodeRow(collections)))
}

/** Combined import bounds: memory 128·N·r ≤ 1 GiB, work N·r·p ≤ 2^25 (64× this SDK's own default of logN 16, r 8, p 1). */
const MAX_IMPORT_KDF_MEMORY = 2 ** 30
const MAX_IMPORT_KDF_WORK = 2 ** 25

function deriveKey(passphrase: string, salt: Uint8Array, logN: number, r: number, p: number): Uint8Array {
  if (!Number.isInteger(logN) || logN < 1 || logN > 22) throw new CashkitError('invalid_input', 'backup: logN out of range')
  if (!Number.isInteger(r) || r < 1 || r > 32) throw new CashkitError('invalid_input', 'backup: scrypt r out of range')
  if (!Number.isInteger(p) || p < 1 || p > 16) throw new CashkitError('invalid_input', 'backup: scrypt p out of range')
  // maxmem must cover scrypt's 128·N·r bytes; 256·N·r gives 2× headroom and
  // equals the former 2**(logN+11) for the default r=8.
  return scrypt(utf8(passphrase.normalize('NFKC')), salt, { N: 2 ** logN, r, p, dkLen: 32, maxmem: 256 * (2 ** logN) * r })
}

function seal(key: Uint8Array, plain: Uint8Array, random: (n: number) => Uint8Array): string {
  const nonce = random(24)
  const ct = xchacha20poly1305(key, nonce, AAD).encrypt(plain)
  const out = new Uint8Array(24 + ct.length)
  out.set(nonce)
  out.set(ct, 24)
  return base64.encode(out)
}

function open(key: Uint8Array, data: string): Uint8Array {
  const raw = base64.decode(data)
  return xchacha20poly1305(key, raw.subarray(0, 24), AAD).decrypt(raw.subarray(24))
}

/** A fingerprint of every value-bearing row's id and version. */
export async function valueFingerprint(ctx: Ctx): Promise<string> {
  const parts: string[] = []
  await ctx.read(async (t) => {
    for (const c of VALUE_BEARING) {
      for (const r of await t.list(c)) {
        // A signer's identity row holds no key (the key lives in the signer): nothing to lose.
        if (c === 'identity' && (r as { priv?: unknown }).priv === undefined) continue
        parts.push(`${c}/${r.id}/${(r as { version?: number }).version ?? 0}`)
      }
    }
  })
  return parts.length === 0 ? '' : toHex(sha256(utf8(parts.join('\n'))))
}

export interface ExportBackupOptions {
  /** scrypt parameters (default logN 16, r 8, p 1). */
  readonly logN?: number
  readonly r?: number
  readonly p?: number
  /**
   * `false`: the export is not recorded as the user's backup (`lastBackupAt` and the fingerprint
   * behind `state.backupStale` stay as they were), e.g. an app's own rollback copy. Default true.
   */
  readonly stamp?: boolean
}

export async function exportBackup(ctx: Ctx, passphrase: string, o: ExportBackupOptions = {}): Promise<string> {
  if (passphrase === '') throw new CashkitError('usage', 'a backup needs a passphrase')
  ctx.requireUnlocked()
  const logN = o.logN ?? 16
  const kdfR = o.r ?? 8
  const kdfP = o.p ?? 1
  const salt = ctx.random(16)
  const key = deriveKey(passphrase, salt, logN, kdfR, kdfP)
  const snapshot = await ctx.read(async (t) => {
    const out: Partial<Record<Collection, unknown[]>> = {}
    for (const c of EXPORTED) out[c] = await t.list(c)
    return out
  })
  const collections: Partial<Record<Collection, unknown[]>> = {}
  for (const c of EXPORTED) {
    const fields = SEALED_FIELDS[c] ?? []
    const rows: unknown[] = []
    for (const r of snapshot[c] ?? []) {
      let row = { ...(r as Record<string, unknown>) }
      for (const f of fields) row = await mapPath(row, f, async (v) => ({ sealed: seal(key, await ctx.deps.vault.open(v as Sealed), ctx.random) }))
      rows.push(row)
    }
    collections[c] = rows
  }
  const file: BackupFile = {
    format: BACKUP_FORMAT,
    version: BACKUP_VERSION,
    walletId: ctx.walletId,
    createdAt: ctx.nowSeconds(),
    kdf: { name: 'scrypt', logN, r: kdfR, p: kdfP, salt: base64.encode(salt) },
    check: seal(key, utf8(CHECK), ctx.random),
    mac: seal(key, collectionsDigest(collections), ctx.random),
    collections,
  }
  const text = encodeRow(file)
  if (o.stamp === false) return text
  // Remember what this backup covers, so state.backupStale can tell when it is behind.
  const fp = await valueFingerprint(ctx)
  await ctx.commit(async (t) => {
    const m = await t.get('meta', 'meta')
    if (m !== undefined) await t.put('meta', { ...m, lastBackupAt: ctx.now(), backupFingerprint: fp, version: m.version + 1 }, m.version)
  })
  return text
}

export interface ImportSummary {
  readonly walletId: string
  readonly holdings: number
  readonly handoffs: number
  readonly connections: number
  readonly identity: boolean
}

/**
 * Decodes and fully checks a backup: format and version, key parameters, passphrase, the
 * integrity tag over every collection, and every sealed field opened. Each opened secret is passed
 * to `reseal` (the importing wallet's vault), or dropped when there is none (`verifyBackup`).
 */
async function decodeBackup(text: string, passphrase: string, reseal: ((plain: Uint8Array) => Promise<Sealed>) | undefined): Promise<{ file: BackupFile; rows: Partial<Record<Collection, Record<string, unknown>[]>> }> {
  let file: BackupFile
  try {
    file = decodeRow<BackupFile>(text)
  } catch (err) {
    throw new CashkitError('invalid_input', 'this is not a cashkit backup: it is not JSON', { cause: err })
  }
  if (file?.format !== BACKUP_FORMAT) throw new CashkitError('invalid_input', 'this is not a cashkit backup')
  if (file.version > BACKUP_VERSION) throw new CashkitError('usage', `this backup was written by a newer cashkit (version ${file.version}); upgrade to import it`)
  if (file.version < BACKUP_VERSION) throw new CashkitError('usage', `this backup was written by an older cashkit (version ${file.version}), whose wallet format this one does not read`)
  if (file.kdf?.name !== 'scrypt' || typeof file.kdf.salt !== 'string') throw new CashkitError('invalid_input', 'this backup has no usable key parameters')
  // Each setting is bounded alone in deriveKey, but not their product: logN 22, r 32, p 16 would
  // ask ~16 GiB and 16× the work, synchronously, before the passphrase is even checked.
  // (Out-of-range single values keep deriveKey's own refusal.)
  const { logN: kLogN, r: kR, p: kP } = file.kdf
  const inRange = [kLogN, kR, kP].every((n) => Number.isInteger(n) && n >= 1) && kLogN <= 22 && kR <= 32 && kP <= 16
  if (inRange && (128 * 2 ** kLogN * kR > MAX_IMPORT_KDF_MEMORY || 2 ** kLogN * kR * kP > MAX_IMPORT_KDF_WORK)) {
    throw new CashkitError('invalid_input', 'backup: scrypt settings exceed what this wallet will derive', { reason: 'kdf_too_costly' })
  }
  const key = deriveKey(passphrase, base64.decode(file.kdf.salt), file.kdf.logN, file.kdf.r, file.kdf.p)
  try {
    open(key, file.check)
  } catch {
    throw new CashkitError('auth', 'wrong passphrase for this backup')
  }
  // Authenticate the whole backup before trusting any of it: a tampered plaintext field (amount,
  // status, verified, token, …), not only a damaged secret, is detected here and refused.
  if (typeof file.mac !== 'string') throw new CashkitError('invalid_input', 'this backup carries no integrity tag, so it cannot be trusted')
  let mac: Uint8Array
  try {
    mac = open(key, file.mac)
  } catch {
    throw new CashkitError('auth', 'wrong passphrase for this backup')
  }
  if (toHex(mac) !== toHex(collectionsDigest(file.collections))) {
    throw new CashkitError('invalid_input', 'this backup failed its integrity check: it was changed after it was written')
  }
  const rows: Partial<Record<Collection, Record<string, unknown>[]>> = {}
  for (const c of EXPORTED) {
    const fields = SEALED_FIELDS[c] ?? []
    const out: Record<string, unknown>[] = []
    for (const r of file.collections[c] ?? []) {
      let row = { ...(r as Record<string, unknown>) }
      for (const f of fields) {
        row = await mapPath(row, f, async (raw) => {
          const v = raw as { sealed?: string }
          if (typeof v.sealed !== 'string') throw new CashkitError('invalid_input', `backup: ${c}.${f} is not sealed`)
          let plain: Uint8Array
          try {
            plain = open(key, v.sealed)
          } catch (err) {
            throw new CashkitError('invalid_input', `backup: ${c}.${f} of ${String(row['id'])} is damaged`, { cause: err })
          }
          if (reseal !== undefined) return reseal(plain)
          plain.fill(0)
          return undefined
        })
      }
      out.push(row)
    }
    rows[c] = out
  }
  return { file, rows }
}

function summaryOf(walletId: string, rows: Partial<Record<Collection, Record<string, unknown>[]>>): ImportSummary {
  return {
    walletId,
    holdings: (rows.holdings ?? []).length,
    handoffs: (rows.handoffs ?? []).length,
    connections: (rows.connections ?? []).length,
    identity: (rows.identity ?? []).length > 0,
  }
}

/**
 * Checks a backup exactly as `importBackup` decodes it (format and version, key parameters,
 * passphrase, integrity tag, every sealed field opened) and returns what it would restore. Writes
 * nothing and needs no unlocked wallet: an app can check a file before deleting a ledger. It does
 * not say whether this wallet would accept it (an import still needs an empty wallet).
 */
export async function verifyBackup(text: string, passphrase: string): Promise<ImportSummary> {
  const { file, rows } = await decodeBackup(text, passphrase, undefined)
  return summaryOf(file.walletId, rows)
}

/**
 * Restores a backup into an empty wallet: every secret is opened with the
 * passphrase and re-sealed with this wallet's vault, and the wallet takes
 * the backup's id. A wallet that already holds anything is refused
 * (`exists`): merging two ledgers is not a restore.
 */
export async function importBackup(ctx: Ctx, text: string, passphrase: string): Promise<ImportSummary> {
  ctx.requireUnlocked()
  const { file, rows } = await decodeBackup(text, passphrase, (plain) => ctx.deps.vault.seal(plain))
  const summary = await ctx.commit(async (t) => {
    for (const c of VALUE_BEARING) {
      const have = await t.list(c)
      // Opening with a signer always records a bare `{source: 'signer', pubkey}` identity (no key, no
      // value): that alone does not make the wallet non-empty, or no app with a signer could restore.
      // A backup of another identity is still refused.
      const id = c === 'identity' && have.length === 1 ? (have[0] as unknown as { source?: unknown; priv?: unknown; pubkey?: unknown }) : undefined
      if (id !== undefined && isBareSigner(id)) {
        const incoming = rows.identity?.[0] as { pubkey?: unknown } | undefined
        if (incoming !== undefined && incoming.pubkey !== id.pubkey) throw new CashkitError('conflict', 'this backup belongs to another identity than the one this wallet signs with')
        continue
      }
      if (have.length > 0) throw new CashkitError('exists', 'this wallet is not empty; restore a backup into a fresh wallet')
    }
    for (const c of EXPORTED) {
      if (c === 'meta') continue
      for (const r of rows[c] ?? []) {
        if (c === 'settings') {
          const cur = await t.get('settings', 'settings')
          await t.put('settings', { ...(r as unknown as Rows['settings']), version: (cur?.version ?? 0) + 1 }, cur?.version ?? 0)
        } else if (c === 'activity') {
          const { id: _id, ...rest } = r
          await t.insert('activity', rest as never)
        } else {
          await t.put(c, r as never)
        }
      }
    }
    const m = await t.get('meta', 'meta')
    if (m !== undefined) {
      const { lastBackupAt: _a, backupFingerprint: _f, ...rest } = m
      await t.put('meta', { ...rest, walletId: file.walletId, version: m.version + 1 }, m.version)
    }
    return summaryOf(file.walletId, rows)
  })
  ctx.walletId = file.walletId
  return summary
}
