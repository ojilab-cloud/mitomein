import Proofs

set_option autoImplicit false

namespace DA.Examples

def readAtom : Atom := ⟨1, 1⟩
def writeAtom : Atom := ⟨1, 2⟩
def adminAtom : Atom := ⟨1, 3⟩
def outsideAtom : Atom := ⟨2, 1⟩
def allPermissions : Permissions := [readAtom, writeAtom, adminAtom, outsideAtom]

def rootContext : Context := ⟨100, .human, 10, 10, .direct⟩
def childContext : Context := ⟨101, .workload 10, 20, 20, .direct⟩
def grandContext : Context := ⟨102, .workload 20, 30, 30, .proxy⟩

def rootPolicy : Policy := {
  id := 0, grantedAt := 0, validUntil := 20,
  delegator := .human, delegatee := 10, recipient := 10, useMode := .direct,
  scope := [readAtom, writeAtom, adminAtom], allowsRedelegation := true, rule := .individual }

def childPolicy : Policy := {
  id := 1, grantedAt := 0, validUntil := 20,
  delegator := .workload 10, delegatee := 20, recipient := 20, useMode := .direct,
  scope := allPermissions, allowsRedelegation := true, rule := .preapproved }

def grandPolicy : Policy := {
  id := 2, grantedAt := 0, validUntil := 20,
  delegator := .workload 20, delegatee := 30, recipient := 30, useMode := .proxy,
  scope := [readAtom], allowsRedelegation := false, rule := .preapproved }

def otherDelegatorPolicy : Policy := {
  childPolicy with id := 7, grantedAt := 3, delegator := .workload 999 }

def rootApproval : Approval := {
  id := 3, grantedAt := 0, validUntil := 6, context := rootContext,
  scope := [readAtom, writeAtom, adminAtom], redelegates := true }

/-- Synthetic inputs: only these exact immutable approval contents are confirmed. -/
def env : Environment := {
  authority := fun _ => allPermissions,
  maxTtl := 10,
  authenticated := fun _ _ _ => true,
  applies := fun _ _ _ => true,
  humanConfirmed := fun _ action => match action with
    | .confirmPolicy p => decide (p ∈ [rootPolicy, childPolicy, grandPolicy, otherDelegatorPolicy])
    | .confirmApproval a => decide (a = rootApproval)
    | .revoke r => decide (r = .approval rootApproval.id) }

def s0 : State := {}
def s1 : State := { s0 with serial := 1, policies := [rootPolicy] }
def s2 : State := { s1 with serial := 2, policies := childPolicy :: s1.policies }
def s3 : State := { s2 with serial := 3, policies := grandPolicy :: s2.policies }
def s4 : State := { s3 with serial := 4, approvals := [rootApproval] }
def s5 : State := { s4 with serial := 5, now := 1 }

def rootBody : Body := {
  id := 5, context := rootContext, permissions := [readAtom, writeAtom, adminAtom],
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
  id := 7, context := childContext, permissions := [readAtom, writeAtom],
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
    ¬ IssueAllowed env m beforeChild (.child { childBody with permissions := [outsideAtom] } root) := by
  cases m <;> decide

theorem missing_individual_approval_refused (m : Interpretation) :
    ¬ IssueAllowed env m s5 (.root { rootBody with approval := none, expiresAt := 10 }) := by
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
    ¬ PolicyGranted env s0 { rootPolicy with scope := [outsideAtom] } := by decide

theorem strict_permission_attenuation :
    root.body.permissions.length = 3 ∧ child.body.permissions.length = 2 ∧
      grand.body.permissions.length = 1 := by decide

def secondRoot : Chain := .root { rootBody with id := 6 }

theorem same_approval_multiple_issues (m : Interpretation) :
    Reachable env m (issue s6 secondRoot) ∧ secondRoot.body.id ≠ root.body.id ∧
      secondRoot.body.approval = root.body.approval := by
  have allowed : IssueAllowed env m s6 secondRoot := by cases m <;> decide
  exact ⟨.next (root_reachable m) (.issue allowed), by decide, by decide⟩

theorem approved_redelegation_can_be_narrowed (m : Interpretation) :
    IssueAllowed env m s5 (.root { rootBody with redelegates := false }) := by
  cases m <;> decide

def beforeApprovalDeadline : State := { s4 with serial := 5, now := 5 }
def lastMomentRoot : Chain := .root { rootBody with issuedAt := 5 }

theorem last_moment_issuance (m : Interpretation) :
    Reachable env m beforeApprovalDeadline ∧
      IssueAllowed env m beforeApprovalDeadline lastMomentRoot ∧
      lastMomentRoot.body.expiresAt = 6 := by
  have h0 : Reachable env m s0 := .initial
  have h1 : Reachable env m s1 := .next h0 (.policy (by decide))
  have h2 : Reachable env m s2 := .next h1 (.policy (by decide))
  have h3 : Reachable env m s3 := .next h2 (.policy (by decide))
  have h4 : Reachable env m s4 := .next h3 (.approve (by decide))
  exact ⟨.next h4 (.advance (by decide)), by cases m <;> decide, rfl⟩

def prePolicy : Policy := { rootPolicy with rule := .preapproved }
def preEnv : Environment := {
  env with humanConfirmed := fun _ action => match action with
    | .confirmPolicy p => decide (p = prePolicy)
    | _ => false }
def preState : State := { now := 1, serial := 2, policies := [prePolicy] }
def preRoot : Chain := .root {
  rootBody with id := 2, policy := prePolicy, approval := none, expiresAt := 10 }

theorem preapproved_initial_issue (m : Interpretation) :
    Reachable preEnv m (issue preState preRoot) := by
  have h0 : Reachable preEnv m ({} : State) := .initial
  have h1 : Reachable preEnv m ({ serial := 1, policies := [prePolicy] } : State) :=
    .next h0 (.policy (by decide))
  have h2 : Reachable preEnv m preState := .next h1 (.advance (by decide))
  exact .next h2 (.issue (by cases m <;> decide))

def lossEnv : Environment := { env with authority := fun time =>
  if time < 3 then allPermissions else [] }

theorem human_authority_loss_refused (m : Interpretation) :
    Reachable lossEnv m beforeChild ∧ ¬ IssueAllowed lossEnv m beforeChild child := by
  have h0 : Reachable lossEnv m s0 := .initial
  have h1 : Reachable lossEnv m s1 := .next h0 (.policy (by decide))
  have h2 : Reachable lossEnv m s2 := .next h1 (.policy (by decide))
  have h3 : Reachable lossEnv m s3 := .next h2 (.policy (by decide))
  have h4 : Reachable lossEnv m s4 := .next h3 (.approve (by decide))
  have h5 : Reachable lossEnv m s5 := .next h4 (.advance (by decide))
  have h6 : Reachable lossEnv m s6 := .next h5 (.issue (by cases m <;> decide))
  exact ⟨.next h6 (.advance (by decide)), by cases m <;> decide⟩

theorem excessive_ttl_refused (m : Interpretation) :
    ¬ IssueAllowed env m s5 (.root { rootBody with ttl := 11 }) := by cases m <;> decide

theorem empty_permissions_refused (m : Interpretation) :
    ¬ IssueAllowed env m s5 (.root { rootBody with permissions := [] }) := by cases m <;> decide

def otherDelegatorState : State := {
  beforeChild with serial := 8, policies := otherDelegatorPolicy :: beforeChild.policies }
def discontinuousBody : Body := { childBody with
  id := 8, policy := otherDelegatorPolicy,
  context := { childContext with delegator := .workload 999 } }
def discontinuousChild : Chain := .child discontinuousBody root

theorem other_delegator_prefix_reachable (m : Interpretation) :
    Reachable env m otherDelegatorState := by
  have before : Reachable env m beforeChild := .next (root_reachable m) (.advance (by decide))
  exact .next before (.policy (by decide))

/-- All admission checks except the parent/delegator identity hold in this reachable state. -/
theorem discontinuous_delegator_isolated (m : Interpretation) :
    Local env otherDelegatorState discontinuousBody root.body.expiresAt ∧
    root ∈ otherDelegatorState.records ∧ root.body.redelegates = true ∧
    Within discontinuousBody.permissions root.body.permissions ∧
    root.body.issuedAt ≤ discontinuousBody.issuedAt ∧
    (∀ a ∈ requiredApprovals m discontinuousChild, approvalLive otherDelegatorState a) ∧
    (∀ p ∈ requiredPolicies m discontinuousChild, policyLive otherDelegatorState p) := by
  cases m <;> decide

theorem discontinuous_delegator_refused (m : Interpretation) :
    ¬ IssueAllowed env m otherDelegatorState discontinuousChild := by
  cases m <;> decide

def grandAfterRevoke : State := {
  afterChild with serial := 10, now := 4, revoked := [.approval rootApproval.id] }
def grandAfterRevokeCandidate : Chain := .child { grandBody with id := 10 } child

theorem grandparent_revocation_reachable (m : Interpretation) : Reachable env m grandAfterRevoke := by
  have h7 : Reachable env m beforeChild := .next (root_reachable m) (.advance (by decide))
  have h8 : Reachable env m afterChild := .next h7 (.issue (child_allowed m))
  have h9 : Reachable env m ({ afterChild with serial := 9, revoked := [.approval rootApproval.id] } : State) :=
    .next h8 (.revoke (by decide))
  exact .next h9 (.advance (by decide))

theorem grandparent_revocation_refused :
    ¬ IssueAllowed env .ancestorApprovals grandAfterRevoke grandAfterRevokeCandidate ∧
      IssueAllowed env .localOnly grandAfterRevoke grandAfterRevokeCandidate := by decide

/-- Equal timestamps do not erase the total order of commit serials. -/
def revokedSameTime : State := {
  beforeChild with serial := 8, revoked := [.approval rootApproval.id] }
def sameTimeChild : Chain := .child { childBody with id := 8 } root

theorem same_time_revoke_before_issue :
    Reachable env .ancestorApprovals revokedSameTime ∧
      ¬ IssueAllowed env .ancestorApprovals revokedSameTime sameTimeChild := by
  have h7 : Reachable env .ancestorApprovals beforeChild :=
    .next (root_reachable _) (.advance (by decide))
  exact ⟨.next h7 (.revoke (by decide)), by decide⟩

theorem same_time_issue_before_revoke :
    Reachable env .ancestorApprovals
      ({ afterChild with serial := 9, revoked := [.approval rootApproval.id] } : State) ∧
      child.body.issuedAt = beforeChild.now ∧ child.body.expiresAt = 6 := by
  have h7 : Reachable env .ancestorApprovals beforeChild :=
    .next (root_reachable _) (.advance (by decide))
  have h8 : Reachable env .ancestorApprovals afterChild := .next h7 (.issue (child_allowed _))
  exact ⟨.next h8 (.revoke (by decide)), rfl, rfl⟩

/-- This separate synthetic Human explicitly confirms every full action supplied to it. -/
def openEnv : Environment := { env with humanConfirmed := fun _ _ => true }
def midPolicy : Policy := { childPolicy with rule := .individual }
def midApproval : Approval := {
  rootApproval with context := childContext, scope := [readAtom, writeAtom] }
def midS1 : State := { serial := 1, policies := [prePolicy] }
def midS2 : State := { midS1 with serial := 2, policies := midPolicy :: midS1.policies }
def midS3 : State := { midS2 with serial := 3, policies := grandPolicy :: midS2.policies }
def midS4 : State := { midS3 with serial := 4, approvals := [midApproval] }
def midS5 : State := { midS4 with serial := 5, now := 1 }
def midRoot : Chain := .root { rootBody with policy := prePolicy, approval := none, sessionUntil := 6 }
def midS6 : State := issue midS5 midRoot
def midS7 : State := { midS6 with serial := 7, now := 3 }
def midChild : Chain := .child { childBody with policy := midPolicy, approval := some midApproval } midRoot
def midS8 : State := issue midS7 midChild
def midS9 : State := { midS8 with serial := 9, revoked := [.approval midApproval.id] }
def midS10 : State := { midS9 with serial := 10, now := 4 }
def midGrand : Chain := .child { grandBody with id := 10 } midChild

theorem middle_ancestor_revocation (m : Interpretation) : Reachable openEnv m midS10 := by
  have h0 : Reachable openEnv m ({} : State) := .initial
  have h1 : Reachable openEnv m midS1 := .next h0 (.policy (by decide))
  have h2 : Reachable openEnv m midS2 := .next h1 (.policy (by decide))
  have h3 : Reachable openEnv m midS3 := .next h2 (.policy (by decide))
  have h4 : Reachable openEnv m midS4 := .next h3 (.approve (by decide))
  have h5 : Reachable openEnv m midS5 := .next h4 (.advance (by decide))
  have h6 : Reachable openEnv m midS6 := .next h5 (.issue (by cases m <;> decide))
  have h7 : Reachable openEnv m midS7 := .next h6 (.advance (by decide))
  have h8 : Reachable openEnv m midS8 := .next h7 (.issue (by cases m <;> decide))
  have h9 : Reachable openEnv m midS9 := .next h8 (.revoke (by decide))
  exact .next h9 (.advance (by decide))

theorem middle_ancestor_revocation_refused :
    ¬ IssueAllowed openEnv .ancestorApprovals midS10 midGrand ∧
      IssueAllowed openEnv .localOnly midS10 midGrand := by decide

def policyS1 : State := { serial := 1, policies := [prePolicy] }
def policyS2 : State := { policyS1 with serial := 2, policies := childPolicy :: policyS1.policies }
def policyS3 : State := { policyS2 with serial := 3, now := 1 }
def policyRoot : Chain := .root {
  rootBody with id := 3, policy := prePolicy, approval := none, sessionUntil := 6 }
def policyS4 : State := issue policyS3 policyRoot
def policyS5 : State := { policyS4 with serial := 5, now := 3 }
def policyS6 : State := { policyS5 with serial := 6, revoked := [.policy prePolicy.id] }
def policyChild : Chain := .child { childBody with id := 6 } policyRoot

theorem ancestor_policy_revocation_reachable (m : Interpretation) : Reachable openEnv m policyS6 := by
  have h0 : Reachable openEnv m ({} : State) := .initial
  have h1 : Reachable openEnv m policyS1 := .next h0 (.policy (by decide))
  have h2 : Reachable openEnv m policyS2 := .next h1 (.policy (by decide))
  have h3 : Reachable openEnv m policyS3 := .next h2 (.advance (by decide))
  have h4 : Reachable openEnv m policyS4 := .next h3 (.issue (by cases m <;> decide))
  have h5 : Reachable openEnv m policyS5 := .next h4 (.advance (by decide))
  exact .next h5 (.revoke (by decide))

theorem ancestor_policy_revocation_comparison :
    IssueAllowed openEnv .localOnly policyS6 policyChild ∧
      IssueAllowed openEnv .ancestorApprovals policyS6 policyChild ∧
      ¬ IssueAllowed openEnv .ancestorEvidence policyS6 policyChild ∧
      policyRoot ∈ policyS6.records ∧ policyRoot.body.expiresAt = 6 := by decide

end DA.Examples
