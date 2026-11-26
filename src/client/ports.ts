// The side-effecting interfaces the client layer runs over (design §3). The
// client never opens a socket itself; an adapter implements RelayPool.
import type { EventTemplate, NostrEvent } from '../core/index.js'

/** A NIP-01 subscription filter. Tag filters use `#<letter>` keys. */
export interface Filter {
  readonly ids?: readonly string[]
  readonly authors?: readonly string[]
  readonly kinds?: readonly number[]
  readonly since?: number
  readonly until?: number
  readonly limit?: number
  readonly '#p'?: readonly string[]
  readonly '#e'?: readonly string[]
  readonly '#P'?: readonly string[]
  readonly '#w'?: readonly string[]
  readonly '#a'?: readonly string[]
  readonly '#k'?: readonly string[]
  readonly '#d'?: readonly string[]
  readonly '#t'?: readonly string[]
  readonly '#n'?: readonly string[]
  readonly '#l'?: readonly string[]
  readonly '#g'?: readonly string[]
  /** NIP-50; sent only to relays that list 50. */
  readonly search?: string
}

export interface SubscriptionHandlers {
  onEvent(e: NostrEvent, relay: string): void
  /** End of stored events on `relay`: the subscription is live from here. */
  onEose(relay: string): void
  /** The relay closed the subscription (CLOSED) or the connection dropped. */
  onClose?(relay: string, reason: string): void
}

export interface RelayPool {
  /** Subscribes on every relay; returns a function that unsubscribes. */
  subscribe(relays: readonly string[], filter: Filter, h: SubscriptionHandlers): () => void
  /**
   * Publishes to one relay and resolves with its OK. A refusal's `message`
   * is the relay's own text, verbatim (a `pow: …` refusal is re-mined), or
   * undefined when the adapter cannot see it.
   */
  publish(relay: string, e: NostrEvent): Promise<{ ok: boolean; message?: string }>
  /** The relay's NIP-11 document, when the adapter can read it. */
  relayInfo?(relay: string): Promise<unknown>
  /**
   * NIP-42: from now on, when a relay refuses a REQ or EVENT
   * `auth-required:`, answer its AUTH challenge with the event `sign`
   * returns for the kind-22242 template, then try once more (undefined
   * stops answering). A challenge alone is never answered, and a `sign`
   * that throws declines that relay. Adapters that cannot authenticate
   * leave this out.
   *
   * `recipientReads`: this pool reads events a relay serves only to their
   * authenticated recipient, and such a relay may withhold them with no
   * refusal (NIP-CP §Wrapping: a gift wrap only to its `p`, by NIP-42). The
   * adapter then also answers a standing challenge when a read ends without
   * one. Only the Cash Pocket's own, isolated pool sets it; an adapter that
   * already answers every challenge may ignore it.
   */
  setAuth?(sign: AuthSigner | undefined, o?: { readonly recipientReads?: boolean }): void
  /**
   * A new pool with its own connections, sharing no socket with this one.
   * Authenticated traffic (the Cash Pocket's, signed in as the user) runs on
   * it, so a Hub inbox, listing, order or zap read on the same relay URL
   * never rides a connection that knows the user. Adapters that cannot open
   * separate connections leave this out.
   */
  isolated?(): RelayPool
}

/** Signs a NIP-42 kind-22242 template as the user. */
export type AuthSigner = (t: EventTemplate) => Promise<NostrEvent>

export interface ClientDeps {
  readonly relays: RelayPool
  /** Milliseconds since the epoch. Default Date.now. */
  readonly clock?: () => number
  /** Default crypto.getRandomValues. */
  readonly random?: (n: number) => Uint8Array
  /**
   * The longest a send waits for its reply, in ms. The wait never outlasts
   * the envelope's own deadline, which comes from the Hub's
   * `max_request_age` and is never an app setting.
   */
  readonly replyWaitMs?: number
  /** How long an NWC call waits for the wallet's response. Default 60 s. */
  readonly nwcTimeoutMs?: number
  /**
   * A relay's NIP-11 document, for its proof-of-work minimum. Default: the
   * pool's `relayInfo`, else an HTTP(S) fetch of the relay URL.
   */
  readonly relayInfo?: (relay: string) => Promise<unknown>
  /**
   * Bounds on proof-of-work mining before the first publish: a difficulty
   * above `maxDifficulty`, or mining longer than `maxMs` (default: the time
   * left before the deadline minus 20 s), is refused as `pow_too_hard`,
   * nothing sent.
   */
  readonly powBudget?: { readonly maxDifficulty?: number; readonly maxMs?: number }
}

export const nowMs = (d: Pick<ClientDeps, 'clock'>): number => (d.clock ?? Date.now)()
export const nowSeconds = (d: Pick<ClientDeps, 'clock'>): number => Math.floor(nowMs(d) / 1000)
export const randomOf = (d: Pick<ClientDeps, 'random'>) =>
  d.random ?? ((n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n)))
