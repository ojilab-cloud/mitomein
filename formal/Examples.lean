import Proofs

set_option autoImplicit false

namespace DA.Examples

def readAtom : Atom := ⟨1, 1⟩
def writeAtom : Atom := ⟨1, 2⟩
def adminAtom : Atom := ⟨1, 3⟩
def allPermissions : Permissions := [readAtom, writeAtom, adminAtom]

def rootContext : Context := ⟨100, .human, 10, 10, .direct⟩
def childContext : Context := ⟨101, .workload 10, 20, 20, .direct⟩
def grandContext : Context := ⟨102, .workload 20, 30, 30, .proxy⟩

def rootPolicy : Policy := {
  id := 0, grantedAt := 0, validUntil := 20,
  delegator := .human, delegatee := 10, recipient := 10, useMode := .direct,
  scope := [readAtom, writeAtom], allowsRedelegation := true, rule := .individual }

def childPolicy : Policy := {
  id := 1, grantedAt := 0, validUntil := 20,
  delegator := .workload 10, delegatee := 20, recipient := 20, useMode := .direct,
  scope := allPermissions, allowsRedelegation := true, rule := .preapproved }

def grandPolicy : Policy := {
  id := 2, grantedAt := 0, validUntil := 20,
  delegator := .workload 20, delegatee := 30, recipient := 30, useMode := .proxy,
  scope := [readAtom], allowsRedelegation := false, rule := .preapproved }

def rootApproval : Approval := {
  id := 3, grantedAt := 0, validUntil := 6, context := rootContext,
  scope := [readAtom, writeAtom], redelegates := true }

/-- Synthetic inputs: only these exact immutable approval contents are confirmed. -/
def env : Environment := {
  authority := fun _ _ => allPermissions,
  authenticated := fun _ _ _ => true,
  applies := fun _ _ _ => true,
  humanConfirmed := fun _ action => match action with
    | .confirmPolicy p => decide (p ∈ [rootPolicy, childPolicy, grandPolicy])
    | .confirmApproval a => decide (a = rootApproval)
    | .revoke r => decide (r = .approval rootApproval.id) }

def s0 : State := {}
def s1 : State := { s0 with serial := 1, policies := [rootPolicy] }
def s2 : State := { s1 with serial := 2, policies := childPolicy :: s1.policies }
def s3 : State := { s2 with serial := 3, policies := grandPolicy :: s2.policies }
def s4 : State := { s3 with serial := 4, approvals := [rootApproval] }
def s5 : State := { s4 with serial := 5, now := 1 }

def rootBody : Body := {
  id := 5, context := rootContext, permissions := [readAtom, writeAtom],
  issuedAt := 1, expiresAt := 6, ttl := 10, sessionUntil := 10,
  redelegates := true, policy := rootPolicy, approval := some rootApproval }

def root : Chain := .root rootBody
def s6 : State := issue s5 root

theorem prefix_reachable (m : Interpretation) : Reachable env m s5 := by
  have h0 : Reachable env m s0 := .initial
  have h1 : Reachable env m s1 := .next h0 (.policy (by decide))
  have h2 : Reachable env m s2 := .next h1 (.policy (by decide))
  have h3 : Reachable env m s3 := .next h2 (.policy (by decide))
  have h4 : Reachable env m s4 := .next h3 (.approve (by decide))
  exact .next h4 (.advance (by decide))

theorem root_allowed (m : Interpretation) : IssueAllowed env m s5 root := by
  cases m <;> decide

theorem root_reachable (m : Interpretation) : Reachable env m s6 :=
  .next (prefix_reachable m) (.issue (root_allowed m))

def beforeChild : State := { s6 with serial := 7, now := 3 }
def childBody : Body := {
  id := 7, context := childContext, permissions := [readAtom],
  issuedAt := 3, expiresAt := 6, ttl := 10, sessionUntil := 10,
  redelegates := true, policy := childPolicy, approval := none }
def child : Chain := .child childBody root
def afterChild : State := issue beforeChild child
def beforeGrand : State := { afterChild with serial := 9, now := 4 }
def grandBody : Body := {
  id := 9, context := grandContext, permissions := [readAtom],
  issuedAt := 4, expiresAt := 6, ttl := 10, sessionUntil := 10,
  redelegates := false, policy := grandPolicy, approval := none }
def grand : Chain := .child grandBody child
def afterGrand : State := issue beforeGrand grand

theorem child_allowed (m : Interpretation) : IssueAllowed env m beforeChild child := by
  cases m <;> decide

theorem grand_allowed (m : Interpretation) : IssueAllowed env m beforeGrand grand := by
  cases m <;> decide

theorem multiple_redelegations_reachable (m : Interpretation) :
    Reachable env m afterGrand ∧ grand ∈ afterGrand.records ∧
      root ∈ grand.ancestors ∧ child ∈ grand.ancestors := by
  have h7 : Reachable env m beforeChild := .next (root_reachable m) (.advance (by decide))
  have h8 : Reachable env m afterChild := .next h7 (.issue (child_allowed m))
  have h9 : Reachable env m beforeGrand := .next h8 (.advance (by decide))
  exact ⟨.next h9 (.issue (grand_allowed m)), by decide, by decide, by decide⟩

/-- The issue's 0/1/2/3 trace, including reachable approval and revocation events. -/
def beforeRevoke : State := { s6 with serial := 7, now := 2 }
def afterRevoke : State := {
  beforeRevoke with serial := 8, revoked := [.approval rootApproval.id] }
def afterRevokeTime3 : State := { afterRevoke with serial := 9, now := 3 }
def counterChild : Chain := .child { childBody with id := 9 } root

theorem revoked_prefix_reachable (m : Interpretation) : Reachable env m afterRevokeTime3 := by
  have h7 : Reachable env m beforeRevoke := .next (root_reachable m) (.advance (by decide))
  have h8 : Reachable env m afterRevoke := .next h7 (.revoke (by decide))
  exact .next h8 (.advance (by decide))

theorem local_interpretation_admits_counterexample :
    IssueAllowed env .localOnly afterRevokeTime3 counterChild := by decide

theorem local_counterexample_reachable :
    Reachable env .localOnly (issue afterRevokeTime3 counterChild) :=
  .next (revoked_prefix_reachable _) (.issue local_interpretation_admits_counterexample)

theorem ancestor_interpretation_refuses_counterexample :
    ¬ IssueAllowed env .ancestorApprovals afterRevokeTime3 counterChild := by decide

theorem revoked_parent_unchanged :
    root ∈ afterRevokeTime3.records ∧ root.body.expiresAt = 6 ∧
      root.body.issuedAt ≤ 3 ∧ 3 < root.body.expiresAt := by decide

/-- These refusals use reachable prefixes, not impossible hand-built parent states. -/
def atDeadline : State := { s6 with serial := 7, now := 6 }
def deadlineChild : Chain := .child { childBody with issuedAt := 6 } root

theorem deadline_prefix_reachable (m : Interpretation) : Reachable env m atDeadline :=
  .next (root_reachable m) (.advance (by decide))

theorem exact_deadline_refused (m : Interpretation) :
    ¬ IssueAllowed env m atDeadline deadlineChild := by cases m <;> decide

def stopChild : Chain := .child { childBody with redelegates := false } root
def afterStopChild : State := issue beforeChild stopChild
def beforeStopGrand : State := { afterStopChild with serial := 9, now := 4 }
def stopGrand : Chain := .child grandBody stopChild

theorem stop_prefix_reachable (m : Interpretation) : Reachable env m beforeStopGrand := by
  have h7 : Reachable env m beforeChild := .next (root_reachable m) (.advance (by decide))
  have allowed : IssueAllowed env m beforeChild stopChild := by cases m <;> decide
  have h8 : Reachable env m afterStopChild := .next h7 (.issue allowed)
  exact .next h8 (.advance (by decide))

theorem redelegation_forbidden_refused (m : Interpretation) :
    ¬ IssueAllowed env m beforeStopGrand stopGrand := by cases m <;> decide

theorem excess_permission_refused (m : Interpretation) :
    ¬ IssueAllowed env m beforeChild (.child { childBody with permissions := [adminAtom] } root) := by
  cases m <;> decide

theorem missing_individual_approval_refused (m : Interpretation) :
    ¬ IssueAllowed env m s5 (.root { rootBody with approval := none }) := by
  cases m <;> decide

theorem different_request_refused (m : Interpretation) :
    ¬ IssueAllowed env m s5 (.root { rootBody with context := { rootContext with request := 999 } }) := by
  cases m <;> decide

theorem different_recipient_refused (m : Interpretation) :
    ¬ IssueAllowed env m s5 (.root { rootBody with context := { rootContext with recipient := 999 } }) := by
  cases m <;> decide

theorem different_mode_refused (m : Interpretation) :
    ¬ IssueAllowed env m s5 (.root { rootBody with context := { rootContext with useMode := .proxy } }) := by
  cases m <;> decide

theorem unconfirmed_content_refused :
    ¬ PolicyGranted env s0 { rootPolicy with scope := allPermissions } := by decide

end DA.Examples
