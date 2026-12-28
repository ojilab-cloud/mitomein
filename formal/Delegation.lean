import Std

set_option autoImplicit false

namespace DA

inductive Principal where
  | human
  | workload (id : Nat)
  deriving DecidableEq, Repr

inductive UseMode where
  | direct
  | proxy
  deriving DecidableEq, Repr

structure Atom where
  target : Nat
  operation : Nat
  deriving DecidableEq, Repr

abbrev Permissions := List Atom

def Within (xs ys : Permissions) : Prop := ∀ x ∈ xs, x ∈ ys

instance (xs ys : Permissions) : Decidable (Within xs ys) :=
  inferInstanceAs (Decidable (∀ x ∈ xs, x ∈ ys))

structure Context where
  request : Nat
  delegator : Principal
  delegatee : Nat
  recipient : Nat
  useMode : UseMode
  deriving DecidableEq, Repr

inductive Rule where
  | preapproved
  | individual
  deriving DecidableEq, Repr

structure Policy where
  id : Nat
  grantedAt : Nat
  validUntil : Nat
  delegator : Principal
  delegatee : Nat
  recipient : Nat
  useMode : UseMode
  scope : Permissions
  allowsRedelegation : Bool
  rule : Rule
  deriving DecidableEq, Repr

structure Approval where
  id : Nat
  grantedAt : Nat
  validUntil : Nat
  context : Context
  scope : Permissions
  redelegates : Bool
  deriving DecidableEq, Repr

structure Body where
  id : Nat
  context : Context
  permissions : Permissions
  issuedAt : Nat
  expiresAt : Nat
  ttl : Nat
  sessionUntil : Nat
  redelegates : Bool
  policy : Policy
  approval : Option Approval
  deriving DecidableEq, Repr

/-- A finite immutable parent reference, not an independently supplied ancestor cache. -/
inductive Chain where
  | root (body : Body)
  | child (body : Body) (parent : Chain)
  deriving DecidableEq, Repr

def Chain.body : Chain → Body
  | .root d => d
  | .child d _ => d

def Chain.ancestors : Chain → List Chain
  | .root _ => []
  | .child _ p => p :: p.ancestors

def Chain.approvals : Chain → List Approval
  | .root d => d.approval.toList
  | .child d p => d.approval.toList ++ p.approvals

def Chain.origin : Chain → Chain
  | .root d => .root d
  | .child _ p => p.origin

def Chain.policies : Chain → List Policy
  | .root d => [d.policy]
  | .child d p => d.policy :: p.policies

inductive Interpretation where
  | localOnly
  | ancestorApprovals
  | ancestorEvidence
  deriving DecidableEq, Repr

def requiredApprovals (m : Interpretation) (c : Chain) : List Approval :=
  match m with
  | .localOnly => c.body.approval.toList
  | .ancestorApprovals => c.approvals
  | .ancestorEvidence => c.approvals

def requiredPolicies (m : Interpretation) (c : Chain) : List Policy :=
  match m with
  | .ancestorEvidence => c.policies
  | _ => [c.body.policy]

inductive EvidenceRef where
  | policy (id : Nat)
  | approval (id : Nat)
  deriving DecidableEq, Repr

structure State where
  now : Nat := 0
  serial : Nat := 0
  policies : List Policy := []
  approvals : List Approval := []
  revoked : List EvidenceRef := []
  records : List Chain := []
  deriving DecidableEq, Repr

inductive HumanAction where
  | confirmPolicy (policy : Policy)
  | confirmApproval (approval : Approval)
  | revoke (reference : EvidenceRef)
  deriving DecidableEq, Repr

/-- External meanings are explicit inputs, not logical axioms or implementation claims. -/
structure Environment where
  authority : Nat → Permissions
  maxTtl : Nat
  authenticated : Nat → Context → Nat → Bool
  humanConfirmed : Nat → HumanAction → Bool
  applies : Nat → Policy → Context → Bool

def policyMatches (p : Policy) (c : Context) : Prop :=
  p.delegator = c.delegator ∧ p.delegatee = c.delegatee ∧
  p.recipient = c.recipient ∧ p.useMode = c.useMode

def policyLive (s : State) (p : Policy) : Prop :=
  p ∈ s.policies ∧ .policy p.id ∉ s.revoked ∧ p.grantedAt ≤ s.now ∧ s.now < p.validUntil

def approvalLive (s : State) (a : Approval) : Prop :=
  a ∈ s.approvals ∧ .approval a.id ∉ s.revoked ∧ a.grantedAt ≤ s.now ∧ s.now < a.validUntil

def approvalOK (s : State) (d : Body) : Prop :=
  match d.policy.rule, d.approval with
  | .preapproved, none => True
  | .individual, some a => approvalLive s a ∧ a.context = d.context ∧
      Within d.permissions a.scope ∧ (d.redelegates = true → a.redelegates = true)
  | _, _ => False

def approvalLimit (d : Body) : Nat :=
  match d.approval with
  | none => d.issuedAt + d.ttl
  | some a => a.validUntil

def expiry (d : Body) (parentUntil : Nat) : Nat :=
  min (min (min (min (d.issuedAt + d.ttl) d.sessionUntil) d.policy.validUntil)
    (approvalLimit d)) parentUntil

def identityOK (s : State) (d : Body) : Prop :=
  d.id = s.serial ∧ d.issuedAt = s.now

def scopeOK (e : Environment) (s : State) (d : Body) : Prop :=
  Within d.permissions (e.authority s.now) ∧
  Within d.permissions d.policy.scope

def evidenceOK (e : Environment) (s : State) (d : Body) : Prop :=
  policyLive s d.policy ∧ policyMatches d.policy d.context ∧
  e.applies s.now d.policy d.context = true ∧ approvalOK s d ∧
  (d.redelegates = true → d.policy.allowsRedelegation = true)

def timeOK (d : Body) (parentUntil : Nat) : Prop :=
  d.issuedAt < d.expiresAt ∧ d.expiresAt = expiry d parentUntil

def ttlOK (e : Environment) (d : Body) : Prop :=
  0 < d.ttl ∧ d.ttl ≤ e.maxTtl ∧ d.permissions ≠ []

/-- Only one-hop conditions. No all-ancestor conclusion is an admission premise. -/
def Local (e : Environment) (s : State) (d : Body) (parentUntil : Nat) : Prop :=
  identityOK s d ∧ scopeOK e s d ∧ evidenceOK e s d ∧
  e.authenticated s.now d.context d.sessionUntil = true ∧ timeOK d parentUntil ∧ ttlOK e d

def Edge (p : Chain) (d : Body) : Prop :=
  d.context.delegator = .workload p.body.context.delegatee ∧
  p.body.redelegates = true ∧ Within d.permissions p.body.permissions ∧
  p.body.issuedAt ≤ d.issuedAt

def IssueAllowed (e : Environment) (m : Interpretation) (s : State) (c : Chain) : Prop :=
  (match c with
   | .root d => d.context.delegator = .human ∧ Local e s d (d.issuedAt + d.ttl)
   | .child d p => p ∈ s.records ∧ Edge p d ∧ Local e s d p.body.expiresAt) ∧
  (∀ a ∈ requiredApprovals m c, approvalLive s a) ∧
  (∀ p ∈ requiredPolicies m c, policyLive s p)

instance (s : State) (p : Policy) : Decidable (policyLive s p) := by
  unfold policyLive
  infer_instance

instance (s : State) (a : Approval) : Decidable (approvalLive s a) := by
  unfold approvalLive
  infer_instance

instance (s : State) (d : Body) : Decidable (approvalOK s d) := by
  unfold approvalOK
  cases d.policy.rule <;> cases d.approval <;> dsimp <;> infer_instance

instance (e : Environment) (s : State) (d : Body) (bound : Nat) :
    Decidable (Local e s d bound) := by
  unfold Local identityOK scopeOK evidenceOK policyLive policyMatches timeOK ttlOK
  infer_instance

instance (p : Chain) (d : Body) : Decidable (Edge p d) := by
  unfold Edge
  infer_instance

instance (e : Environment) (m : Interpretation) (s : State) (c : Chain) :
    Decidable (IssueAllowed e m s c) := by
  unfold IssueAllowed
  cases c <;> dsimp <;> infer_instance

def PolicyGranted (e : Environment) (s : State) (p : Policy) : Prop :=
  p.id = s.serial ∧ p.grantedAt = s.now ∧ s.now < p.validUntil ∧
  e.humanConfirmed s.now (.confirmPolicy p) = true ∧ Within p.scope (e.authority s.now)

def ApprovalGranted (e : Environment) (s : State) (a : Approval) : Prop :=
  a.id = s.serial ∧ a.grantedAt = s.now ∧ s.now < a.validUntil ∧
  e.humanConfirmed s.now (.confirmApproval a) = true ∧ Within a.scope (e.authority s.now)

instance (e : Environment) (s : State) (p : Policy) : Decidable (PolicyGranted e s p) := by
  unfold PolicyGranted
  infer_instance

instance (e : Environment) (s : State) (a : Approval) : Decidable (ApprovalGranted e s a) := by
  unfold ApprovalGranted
  infer_instance

def issue (s : State) (c : Chain) : State :=
  { s with serial := s.serial + 1, records := c :: s.records }

inductive Step (e : Environment) (m : Interpretation) : State → State → Prop where
  | policy {s p} : PolicyGranted e s p →
      Step e m s { s with serial := s.serial + 1, policies := p :: s.policies }
  | approve {s a} : ApprovalGranted e s a →
      Step e m s { s with serial := s.serial + 1, approvals := a :: s.approvals }
  | revoke {s r} : e.humanConfirmed s.now (.revoke r) = true →
      Step e m s { s with serial := s.serial + 1, revoked := r :: s.revoked }
  | advance {s t} : s.now ≤ t →
      Step e m s { s with serial := s.serial + 1, now := t }
  | issue {s c} : IssueAllowed e m s c → Step e m s (issue s c)

inductive Steps (e : Environment) (m : Interpretation) : State → State → Prop where
  | refl (s) : Steps e m s s
  | next {s t u} : Steps e m s t → Step e m t u → Steps e m s u

inductive Reachable (e : Environment) (m : Interpretation) : State → Prop where
  | initial : Reachable e m {}
  | next {s t} : Reachable e m s → Step e m s t → Reachable e m t

/-- A proof certificate assembled by history induction, never required by Step.issue. -/
inductive Certified (e : Environment) : Chain → Prop where
  | root {s d} : d.context.delegator = .human →
      Local e s d (d.issuedAt + d.ttl) → Certified e (.root d)
  | child {s d p} : Certified e p → Edge p d →
      Local e s d p.body.expiresAt → p.body.id < d.id → Certified e (.child d p)

end DA
