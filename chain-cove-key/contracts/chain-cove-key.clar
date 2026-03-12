;; ChainCove Key - Zero-Knowledge Identity Verification
;; Clarity Version: 3 | Epoch: 3.0
;; Implements selective disclosure identity attestations with reputation NFTs

;; =============================================================================
;; TRAITS
;; =============================================================================

(define-trait sip009-nft-trait
  (
    (get-last-token-id () (response uint uint))
    (get-token-uri (uint) (response (optional (string-ascii 256)) uint))
    (get-owner (uint) (response (optional principal) uint))
    (transfer (uint principal principal) (response bool uint))
  )
)

;; =============================================================================
;; CONSTANTS
;; =============================================================================

(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-NOT-AUTHORIZED       (err u100))
(define-constant ERR-ALREADY-EXISTS       (err u101))
(define-constant ERR-NOT-FOUND            (err u102))
(define-constant ERR-INVALID-PROOF        (err u103))
(define-constant ERR-GUARDIAN-INACTIVE    (err u104))
(define-constant ERR-INSUFFICIENT-STAKE   (err u105))
(define-constant ERR-FRAGMENT-LOCKED      (err u106))
(define-constant ERR-THRESHOLD-NOT-MET    (err u107))
(define-constant ERR-ALREADY-ATTESTED     (err u108))
(define-constant ERR-TRANSFER-FAILED      (err u109))

;; Verification tier levels
(define-constant TIER-BASIC       u1)
(define-constant TIER-STANDARD    u2)
(define-constant TIER-ADVANCED    u3)

;; Guardian minimum stake (in uSTX)
(define-constant MIN-GUARDIAN-STAKE u1000000000) ;; 1000 STX

;; Attestation quorum: minimum guardians required
(define-constant QUORUM-THRESHOLD u3)

;; Reputation crystal score bounds
(define-constant MAX-REPUTATION-SCORE u1000)
(define-constant BASE-REPUTATION-SCORE u100)

;; =============================================================================
;; DATA VARS
;; =============================================================================

(define-data-var last-token-id uint u0)
(define-data-var total-guardians uint u0)
(define-data-var protocol-paused bool false)

;; =============================================================================
;; DATA MAPS
;; =============================================================================

;; Identity fragment registry: stores commitment hash per user
;; commitment = Merkle root of identity attribute leaves
(define-map identity-fragments
  { owner: principal }
  {
    commitment-hash: (buff 32),    ;; zkSNARK Merkle root commitment
    tier:            uint,          ;; verification tier (1-3)
    created-at:      uint,          ;; block height
    updated-at:      uint,
    locked:          bool,          ;; locked while attestation in progress
    attestation-count: uint
  }
)

;; Selective disclosure proofs submitted by users for specific verifier apps
(define-map disclosure-proofs
  { owner: principal, verifier: principal, proof-id: (buff 16) }
  {
    attribute-key:  (string-ascii 64),   ;; e.g. "age-over-18", "credit-score-range"
    proof-hash:     (buff 32),            ;; zkSNARK proof hash
    valid-until:    uint,                 ;; block height expiry
    disclosed-at:   uint,
    tier-required:  uint
  }
)

;; Identity Guardians - decentralized validators
(define-map guardians
  { guardian: principal }
  {
    staked-amount:   uint,
    active:          bool,
    attestations:    uint,   ;; total successful attestations
    slashes:         uint,   ;; times penalized
    registered-at:   uint
  }
)

;; Attestation requests - users request guardians to verify their commitment
(define-map attestation-requests
  { owner: principal, request-id: (buff 16) }
  {
    commitment-hash:   (buff 32),
    tier:              uint,
    approvals:         uint,
    rejections:        uint,
    finalized:         bool,
    created-at:        uint
  }
)

;; Guardian votes on attestation requests
(define-map attestation-votes
  { owner: principal, request-id: (buff 16), guardian: principal }
  { approved: bool, voted-at: uint }
)

;; Reputation Crystal NFTs (SIP-009 style)
(define-map reputation-crystals
  { token-id: uint }
  {
    owner:       principal,
    score:       uint,
    tier:        uint,
    minted-at:   uint,
    updated-at:  uint,
    uri:         (string-ascii 256)
  }
)

;; One crystal per user
(define-map user-crystal
  { owner: principal }
  { token-id: uint }
)

;; Cross-chain reputation bridge records
(define-map reputation-bridge
  { chain-id: (string-ascii 32), owner: principal }
  {
    score-snapshot:  uint,
    bridged-at:      uint,
    proof-hash:      (buff 32)
  }
)

;; =============================================================================
;; PRIVATE HELPERS
;; =============================================================================

(define-private (is-contract-owner)
  (is-eq tx-sender CONTRACT-OWNER)
)

(define-private (is-active-guardian (guardian principal))
  (match (map-get? guardians { guardian: guardian })
    g (and (get active g) (>= (get staked-amount g) MIN-GUARDIAN-STAKE))
    false
  )
)

(define-private (has-fragment (owner principal))
  (is-some (map-get? identity-fragments { owner: owner }))
)

(define-private (get-block-height)
  stacks-block-height
)

(define-private (score-delta-for-tier (tier uint))
  (if (is-eq tier TIER-ADVANCED) u30
    (if (is-eq tier TIER-STANDARD) u20
      u10
    )
  )
)

;; Increment reputation score, capped at MAX
(define-private (increment-score (current uint) (delta uint))
  (let ((new-score (+ current delta)))
    (if (> new-score MAX-REPUTATION-SCORE)
      MAX-REPUTATION-SCORE
      new-score
    )
  )
)

;; =============================================================================
;; GUARDIAN MANAGEMENT
;; =============================================================================

;; Register as an Identity Guardian by staking STX
(define-public (register-guardian)
  (let (
    (existing (map-get? guardians { guardian: tx-sender }))
    (stake-amount MIN-GUARDIAN-STAKE)
  )
    (asserts! (is-none existing) ERR-ALREADY-EXISTS)
    (asserts! (not (var-get protocol-paused)) ERR-NOT-AUTHORIZED)
    (try! (stx-transfer? stake-amount tx-sender (as-contract tx-sender)))
    (map-set guardians { guardian: tx-sender }
      {
        staked-amount:  stake-amount,
        active:         true,
        attestations:   u0,
        slashes:        u0,
        registered-at:  (get-block-height)
      }
    )
    (var-set total-guardians (+ (var-get total-guardians) u1))
    (ok true)
  )
)

;; Guardian voluntarily deactivates and withdraws stake
(define-public (deregister-guardian)
  (let ((g (unwrap! (map-get? guardians { guardian: tx-sender }) ERR-NOT-FOUND)))
    (asserts! (get active g) ERR-GUARDIAN-INACTIVE)
    (try! (as-contract (stx-transfer? (get staked-amount g) tx-sender tx-sender)))
    (map-set guardians { guardian: tx-sender }
      (merge g { active: false, staked-amount: u0 })
    )
    (var-set total-guardians (- (var-get total-guardians) u1))
    (ok true)
  )
)

;; Owner can slash a misbehaving guardian (partial slash = 50%)
(define-public (slash-guardian (guardian principal))
  (let ((g (unwrap! (map-get? guardians { guardian: guardian }) ERR-NOT-FOUND)))
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (let ((slash-amount (/ (get staked-amount g) u2)))
      (map-set guardians { guardian: guardian }
        (merge g {
          staked-amount: (- (get staked-amount g) slash-amount),
          slashes:       (+ (get slashes g) u1),
          active:        (>= (- (get staked-amount g) slash-amount) MIN-GUARDIAN-STAKE)
        })
      )
      (ok slash-amount)
    )
  )
)

;; =============================================================================
;; IDENTITY FRAGMENT MANAGEMENT
;; =============================================================================

;; Register identity commitment (Merkle root from off-chain zkSNARK generation)
(define-public (register-identity
    (commitment-hash (buff 32))
    (tier uint))
  (begin
    (asserts! (not (var-get protocol-paused)) ERR-NOT-AUTHORIZED)
    (asserts! (is-none (map-get? identity-fragments { owner: tx-sender })) ERR-ALREADY-EXISTS)
    (asserts! (and (>= tier TIER-BASIC) (<= tier TIER-ADVANCED)) ERR-INVALID-PROOF)
    (map-set identity-fragments { owner: tx-sender }
      {
        commitment-hash:   commitment-hash,
        tier:              tier,
        created-at:        (get-block-height),
        updated-at:        (get-block-height),
        locked:            false,
        attestation-count: u0
      }
    )
    (ok true)
  )
)

;; Update commitment hash (e.g., after attribute change), resets attestation
(define-public (update-identity-commitment (new-commitment (buff 32)))
  (let ((frag (unwrap! (map-get? identity-fragments { owner: tx-sender }) ERR-NOT-FOUND)))
    (asserts! (not (get locked frag)) ERR-FRAGMENT-LOCKED)
    (map-set identity-fragments { owner: tx-sender }
      (merge frag {
        commitment-hash:   new-commitment,
        updated-at:        (get-block-height),
        attestation-count: u0
      })
    )
    (ok true)
  )
)

;; =============================================================================
;; SELECTIVE DISCLOSURE
;; =============================================================================

;; Submit a zkSNARK proof to a specific verifier for a specific attribute
(define-public (submit-disclosure
    (verifier    principal)
    (proof-id    (buff 16))
    (attribute   (string-ascii 64))
    (proof-hash  (buff 32))
    (validity-blocks uint)
    (tier-required   uint))
  (let ((frag (unwrap! (map-get? identity-fragments { owner: tx-sender }) ERR-NOT-FOUND)))
    (asserts! (not (var-get protocol-paused)) ERR-NOT-AUTHORIZED)
    (asserts! (>= (get tier frag) tier-required) ERR-NOT-AUTHORIZED)
    (asserts! (> (len proof-hash) u0) ERR-INVALID-PROOF)
    (map-set disclosure-proofs
      { owner: tx-sender, verifier: verifier, proof-id: proof-id }
      {
        attribute-key: attribute,
        proof-hash:    proof-hash,
        valid-until:   (+ (get-block-height) validity-blocks),
        disclosed-at:  (get-block-height),
        tier-required: tier-required
      }
    )
    (ok true)
  )
)

;; Verifier checks if a proof is valid and unexpired
(define-read-only (verify-disclosure
    (owner    principal)
    (verifier principal)
    (proof-id (buff 16)))
  (match (map-get? disclosure-proofs { owner: owner, verifier: verifier, proof-id: proof-id })
    proof
      (ok {
        valid:         (< (get-block-height) (get valid-until proof)),
        attribute-key: (get attribute-key proof),
        tier-required: (get tier-required proof),
        disclosed-at:  (get disclosed-at proof)
      })
    ERR-NOT-FOUND
  )
)

;; =============================================================================
;; PROOF OF ATTESTATION CONSENSUS
;; =============================================================================

;; User opens an attestation request for their commitment
(define-public (open-attestation-request
    (request-id      (buff 16))
    (commitment-hash (buff 32))
    (tier            uint))
  (let ((frag (unwrap! (map-get? identity-fragments { owner: tx-sender }) ERR-NOT-FOUND)))
    (asserts! (not (get locked frag)) ERR-FRAGMENT-LOCKED)
    (asserts! (is-none (map-get? attestation-requests { owner: tx-sender, request-id: request-id })) ERR-ALREADY-EXISTS)
    ;; Lock fragment during attestation
    (map-set identity-fragments { owner: tx-sender }
      (merge frag { locked: true })
    )
    (map-set attestation-requests
      { owner: tx-sender, request-id: request-id }
      {
        commitment-hash: commitment-hash,
        tier:            tier,
        approvals:       u0,
        rejections:      u0,
        finalized:       false,
        created-at:      (get-block-height)
      }
    )
    (ok true)
  )
)

;; Guardian votes to approve or reject an attestation request
(define-public (cast-attestation-vote
    (owner      principal)
    (request-id (buff 16))
    (approve    bool))
  (let (
    (req (unwrap! (map-get? attestation-requests { owner: owner, request-id: request-id }) ERR-NOT-FOUND))
    (g   (unwrap! (map-get? guardians { guardian: tx-sender }) ERR-NOT-FOUND))
  )
    (asserts! (is-active-guardian tx-sender) ERR-GUARDIAN-INACTIVE)
    (asserts! (not (get finalized req)) ERR-ALREADY-ATTESTED)
    (asserts! (is-none (map-get? attestation-votes { owner: owner, request-id: request-id, guardian: tx-sender })) ERR-ALREADY-ATTESTED)
    (map-set attestation-votes
      { owner: owner, request-id: request-id, guardian: tx-sender }
      { approved: approve, voted-at: (get-block-height) }
    )
    (if approve
      (map-set attestation-requests { owner: owner, request-id: request-id }
        (merge req { approvals: (+ (get approvals req) u1) })
      )
      (map-set attestation-requests { owner: owner, request-id: request-id }
        (merge req { rejections: (+ (get rejections req) u1) })
      )
    )
    ;; Update guardian stats
    (map-set guardians { guardian: tx-sender }
      (merge g { attestations: (+ (get attestations g) u1) })
    )
    (ok true)
  )
)

;; Finalize attestation once quorum is met - called by identity owner
(define-public (finalize-attestation (request-id (buff 16)))
  (let (
    (req  (unwrap! (map-get? attestation-requests { owner: tx-sender, request-id: request-id }) ERR-NOT-FOUND))
    (frag (unwrap! (map-get? identity-fragments { owner: tx-sender }) ERR-NOT-FOUND))
  )
    (asserts! (not (get finalized req)) ERR-ALREADY-ATTESTED)
    (asserts! (>= (get approvals req) QUORUM-THRESHOLD) ERR-THRESHOLD-NOT-MET)
    ;; Unlock fragment and increment attestation count
    (map-set identity-fragments { owner: tx-sender }
      (merge frag {
        locked:            false,
        attestation-count: (+ (get attestation-count frag) u1),
        updated-at:        (get-block-height)
      })
    )
    (map-set attestation-requests { owner: tx-sender, request-id: request-id }
      (merge req { finalized: true })
    )
    ;; Mint or evolve reputation crystal
    (try! (evolve-reputation-crystal tx-sender (get tier req)))
    (ok true)
  )
)

;; =============================================================================
;; REPUTATION CRYSTAL NFT
;; =============================================================================

;; Internal: mint or update reputation crystal for a user
(define-private (evolve-reputation-crystal (owner principal) (tier uint))
  (match (map-get? user-crystal { owner: owner })
    existing
      ;; Crystal exists - evolve score
      (let ((crystal (unwrap! (map-get? reputation-crystals { token-id: (get token-id existing) }) ERR-NOT-FOUND)))
        (map-set reputation-crystals { token-id: (get token-id existing) }
          (merge crystal {
            score:      (increment-score (get score crystal) (score-delta-for-tier tier)),
            tier:       (if (> tier (get tier crystal)) tier (get tier crystal)),
            updated-at: (get-block-height)
          })
        )
        (ok true)
      )
    ;; No crystal - mint new one
    (let ((new-id (+ (var-get last-token-id) u1)))
      (var-set last-token-id new-id)
      (map-set reputation-crystals { token-id: new-id }
        {
          owner:      owner,
          score:      (+ BASE-REPUTATION-SCORE (score-delta-for-tier tier)),
          tier:       tier,
          minted-at:  (get-block-height),
          updated-at: (get-block-height),
          uri:        "https://chaincove.io/crystal/"
        }
      )
      (map-set user-crystal { owner: owner } { token-id: new-id })
      (ok true)
    )
  )
)

;; SIP-009: get last token id
(define-read-only (get-last-token-id)
  (ok (var-get last-token-id))
)

;; SIP-009: get token URI
(define-read-only (get-token-uri (token-id uint))
  (match (map-get? reputation-crystals { token-id: token-id })
    c (ok (some (get uri c)))
    (ok none)
  )
)

;; SIP-009: get owner
(define-read-only (get-owner (token-id uint))
  (match (map-get? reputation-crystals { token-id: token-id })
    c (ok (some (get owner c)))
    (ok none)
  )
)

;; SIP-009: transfer - crystals are soulbound (non-transferable)
(define-public (transfer (token-id uint) (sender principal) (recipient principal))
  ERR-NOT-AUTHORIZED
)

;; =============================================================================
;; CROSS-CHAIN REPUTATION BRIDGE
;; =============================================================================

;; Snapshot and record current reputation for a target chain
(define-public (bridge-reputation
    (target-chain (string-ascii 32))
    (proof-hash   (buff 32)))
  (let (
    (crystal-entry (unwrap! (map-get? user-crystal { owner: tx-sender }) ERR-NOT-FOUND))
    (dummy u0)
  )
  (let (
    (crystal (unwrap! (map-get? reputation-crystals { token-id: (get token-id crystal-entry) }) ERR-NOT-FOUND))
  )
    (map-set reputation-bridge
      { chain-id: target-chain, owner: tx-sender }
      {
        score-snapshot: (get score crystal),
        bridged-at:     (get-block-height),
        proof-hash:     proof-hash
      }
    )
    (ok (get score crystal))
  ))
)

;; Read bridged reputation for a user on a given chain
(define-read-only (get-bridged-reputation (owner principal) (target-chain (string-ascii 32)))
  (match (map-get? reputation-bridge { chain-id: target-chain, owner: owner })
    r (ok r)
    ERR-NOT-FOUND
  )
)

;; =============================================================================
;; READ-ONLY QUERIES
;; =============================================================================

(define-read-only (get-identity-fragment (owner principal))
  (match (map-get? identity-fragments { owner: owner })
    f (ok f)
    ERR-NOT-FOUND
  )
)

(define-read-only (get-guardian-info (guardian principal))
  (match (map-get? guardians { guardian: guardian })
    g (ok g)
    ERR-NOT-FOUND
  )
)

(define-read-only (get-attestation-request (owner principal) (request-id (buff 16)))
  (match (map-get? attestation-requests { owner: owner, request-id: request-id })
    r (ok r)
    ERR-NOT-FOUND
  )
)

(define-read-only (get-reputation-crystal (owner principal))
  (match (map-get? user-crystal { owner: owner })
    entry
      (match (map-get? reputation-crystals { token-id: (get token-id entry) })
        c (ok c)
        ERR-NOT-FOUND
      )
    ERR-NOT-FOUND
  )
)

(define-read-only (get-protocol-stats)
  (ok {
    total-guardians: (var-get total-guardians),
    total-crystals:  (var-get last-token-id),
    paused:          (var-get protocol-paused)
  })
)

;; =============================================================================
;; ADMIN
;; =============================================================================

(define-public (set-protocol-paused (paused bool))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (var-set protocol-paused paused)
    (ok true)
  )
)
