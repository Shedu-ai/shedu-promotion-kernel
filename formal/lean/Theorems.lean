import Reducer

namespace Promotion

def Required (c : PlanCheck) : Prop :=
  c.effect = .blocking ∧ c.resultConsumer = .dispositionReducer

def WellFormedPlan (p : Plan) : Prop :=
  (p.checks.map PlanCheck.checkId).Nodup ∧
  ∀ c ∈ p.checks, c.effect = .blocking → c.resultConsumer = .dispositionReducer

def Obligation.check (o : Obligation) : PlanCheck :=
  ⟨o.checkId, o.packId, .blocking, .dispositionReducer⟩

/-- The caller supplies the obligations independently of the plan. -/
def PlanComplete (mandatory : List Obligation) (p : Plan) : Prop :=
  ∀ o ∈ mandatory, p.checks.filter (fun c => c.checkId == o.checkId) = [o.check]

def SuppliedResult.key : SuppliedResult → Option String
  | .malformed => none
  | .valid r => some r.checkId

def atId (xs : Inputs) (k : String) : Inputs :=
  xs.filter (fun x => x.key == some k)

def Bound (p : Plan) (d : String) : SuppliedResult → Prop
  | .malformed => False
  | .valid r => ∃ c, owner p r.checkId = some c ∧ c ∈ p.checks ∧
      r.checkId = c.checkId ∧ r.packId = c.packId ∧ r.effect = c.effect ∧
      r.planDigest = d ∧ r.candidateId = p.candidateId

def CleanResults (p : Plan) (d : String) (xs : Inputs) : Prop :=
  (∀ x ∈ xs, Bound p d x) ∧ (xs.filterMap SuppliedResult.key).Nodup

/-- A singleton list counts occurrences, including identical copies. -/
def ExactlyOnePass (xs : Inputs) (k : String) : Prop :=
  ∃ r : CheckResult, atId xs k = [.valid r] ∧ r.outcome = .pass

variable {p : Plan} {d : String} {xs ys : Inputs}

private theorem binds_iff (r : CheckResult) :
    binds p d r = true ↔ Bound p d (.valid r) := by
  cases h : owner p r.checkId with
  | none => simp [binds, Bound, h]
  | some c =>
    have mem : c ∈ p.checks := by
      simpa using List.mem_of_find?_eq_some (show p.checks.reverse.find? _ = some c from h)
    have id : c.checkId = r.checkId := by
      simpa using List.find?_some (show p.checks.reverse.find? _ = some c from h)
    simp [binds, Bound, h, mem, id, and_assoc]

private def Free (seen : Index) (xs : Inputs) : Prop :=
  ∀ k ∈ xs.filterMap SuppliedResult.key, seen k = none

private theorem free_insert (seen : Index) (r : CheckResult) :
    Free (insertResult seen r) xs ↔
    r.checkId ∉ xs.filterMap SuppliedResult.key ∧ Free seen xs := by
  constructor
  · intro h
    have fresh : r.checkId ∉ xs.filterMap SuppliedResult.key := by
      intro hm
      simpa [insertResult] using h _ hm
    exact ⟨fresh, fun k hk => by
      simpa [insertResult, show k ≠ r.checkId from fun e => fresh (e ▸ hk)] using h k hk⟩
  · rintro ⟨fresh, free⟩ k hk
    simp [insertResult, show k ≠ r.checkId from fun e => fresh (e ▸ hk), free k hk]

private theorem scan_clean (seen : Index) :
    (scan p d seen xs).errors = [] ↔ CleanResults p d xs ∧ Free seen xs := by
  induction xs generalizing seen with
  | nil => simp [scan, CleanResults, Free]
  | cons x xs ih =>
    cases x with
    | malformed => simp [scan, Scan.reject, CleanResults, Bound]
    | valid r =>
      have free : Free seen (.valid r :: xs) ↔ seen r.checkId = none ∧ Free seen xs := by
        simp [Free, SuppliedResult.key]
      rw [free]
      cases h : seen r.checkId with
      | some v => simp [scan, h, Scan.reject]
      | none =>
        by_cases hb : binds p d r = true
        · simp [scan, h, hb, ih, free_insert, CleanResults, SuppliedResult.key,
            (binds_iff r).mp hb, and_assoc, and_left_comm, and_comm]
        · simp [scan, h, hb, Scan.reject, CleanResults, ← binds_iff]

private theorem scan_index (seen : Index) (ok : (scan p d seen xs).errors = []) (k : String) :
    ((scan p d seen xs).get k).toList.map SuppliedResult.valid =
      (seen k).toList.map SuppliedResult.valid ++ atId xs k := by
  induction xs generalizing seen with
  | nil => simp [scan, atId]
  | cons x xs ih =>
    cases x with
    | malformed => simp [scan, Scan.reject] at ok
    | valid r =>
      have h := (scan_clean seen).mp ok
      have empty := h.2 r.checkId (by simp [SuppliedResult.key])
      have hb := (binds_iff r).mpr (h.1.1 _ (by simp))
      simp [scan, empty, hb] at ok ⊢
      rw [ih _ ok]
      by_cases e : r.checkId = k
      · subst k
        simp [atId, SuppliedResult.key, insertResult, empty]
      · simp [atId, SuppliedResult.key, insertResult, e, Ne.symm e]

private theorem passes (get : Index) (c : PlanCheck) :
    consume get c = none ↔ (Required c → ∃ r : CheckResult,
      (get c.checkId).toList.map SuppliedResult.valid = [.valid r] ∧ r.outcome = .pass) := by
  rcases c with ⟨k, pack, effect, consumer⟩
  cases consumer <;> cases effect <;> simp [consume, Required]
  cases get k with
  | none => simp
  | some r => cases h : r.outcome <;> simp [h]

private theorem no_errors :
    (reduce p d xs).disposition = .promotable ↔
    (scan p d (fun _ => none) xs).errors = [] ∧
    ∀ c ∈ p.checks, consume (scan p d (fun _ => none) xs).get c = none := by
  simp [reduce, List.filterMap_eq_nil_iff]

private theorem initial_clean :
    (scan p d (fun _ => none) xs).errors = [] ↔ CleanResults p d xs := by
  simp [scan_clean, Free]

/-- L1. Every supplied record is valid, bound and unique by check ID. -/
theorem result_binding (h : (reduce p d xs).disposition = .promotable) :
    CleanResults p d xs :=
  initial_clean.mp (no_errors.mp h).1

/-- L2. This equivalence even holds for raw plans with duplicate or misrouted checks.
    Required here means routed blocking checks, exactly as in the second pass. -/
theorem promotable_iff :
    (reduce p d xs).disposition = .promotable ↔
    CleanResults p d xs ∧ ∀ c ∈ p.checks, Required c → ExactlyOnePass xs c.checkId := by
  rw [no_errors, ← initial_clean]
  apply and_congr_right
  intro ok
  simp only [passes, scan_index _ ok, Option.toList_none, List.map_nil, List.nil_append,
    ExactlyOnePass]

/-- L3. A complete plan lifts the decision to independent (check, pack) obligations. -/
theorem promotion_covers_mandatory {mandatory : List Obligation}
    (complete : PlanComplete mandatory p)
    (h : (reduce p d xs).disposition = .promotable) :
    ∀ o ∈ mandatory, atId xs o.checkId =
      [.valid ⟨o.checkId, o.packId, .blocking, d, p.candidateId, .pass⟩] := by
  intro o ho
  have decl := complete o ho
  have listed : o.check ∈ p.checks.filter (fun c => c.checkId == o.checkId) := by
    rw [decl]
    simp
  have mem := (List.mem_filter.mp listed).1
  obtain ⟨r, one, pass⟩ := (promotable_iff.mp h).2 o.check mem ⟨rfl, rfl⟩
  change atId xs o.checkId = [.valid r] at one
  have hr : SuppliedResult.valid r ∈ atId xs o.checkId := by rw [one]; simp
  obtain ⟨rx, eq⟩ := List.mem_filter.mp hr
  have key : r.checkId = o.checkId := by simpa [SuppliedResult.key] using eq
  obtain ⟨c, _, hc, id, pack, effect, digest, candidate⟩ :=
    (result_binding h).1 _ rx
  have hc' : c ∈ p.checks.filter (fun c => c.checkId == o.checkId) :=
    List.mem_filter.mpr ⟨hc, beq_iff_eq.mpr (id.symm.trans key)⟩
  rw [decl, List.mem_singleton] at hc'
  subst c
  change r.packId = o.packId at pack
  change r.effect = .blocking at effect
  rw [one, ← key, ← pack, ← effect, ← digest, ← candidate, ← pass]

private theorem same_decision {a b : Disposition}
    (h : a = .promotable ↔ b = .promotable) : a = b := by
  cases a <;> cases b <;> simp_all

/-- L4. Only clean collections can vary freely on non-required checks. -/
theorem advisory_independence (left : CleanResults p d xs) (right : CleanResults p d ys)
    (agree : ∀ c ∈ p.checks, Required c → atId xs c.checkId = atId ys c.checkId) :
    (reduce p d xs).disposition = (reduce p d ys).disposition := by
  apply same_decision
  rw [promotable_iff, promotable_iff, and_iff_right left, and_iff_right right]
  constructor <;> intro h c hc req <;> specialize h c hc req
  · simpa only [ExactlyOnePass, agree c hc req] using h
  · simpa only [ExactlyOnePass, ← agree c hc req] using h

/-- Binding failure includes malformed inputs, unknown IDs, stale digest or candidate,
    and conflicting pack or effect. Duplicate IDs include identical repetitions. -/
def Failure (p : Plan) (d : String) (xs : Inputs) : Prop :=
  (∃ x ∈ xs, ¬ Bound p d x) ∨
  ¬ (xs.filterMap SuppliedResult.key).Nodup ∨
  ∃ c ∈ p.checks, Required c ∧ (atId xs c.checkId = [] ∨
    ∃ r : CheckResult, .valid r ∈ atId xs c.checkId ∧ r.outcome ≠ .pass)

/-- L5. Missing, stale, conflicting or unsuccessful required evidence fails closed. -/
theorem fail_closed (bad : Failure p d xs) : (reduce p d xs).disposition = .blocked := by
  cases h : (reduce p d xs).disposition with
  | blocked => rfl
  | promotable =>
    obtain ⟨⟨bound, unique⟩, passesAll⟩ := promotable_iff.mp h
    rcases bad with ⟨x, hx, unbound⟩ | duplicate | ⟨c, hc, req, failure⟩
    · exact (unbound (bound x hx)).elim
    · exact (duplicate unique).elim
    · obtain ⟨r, one, pass⟩ := passesAll c hc req
      simp [one, pass] at failure

private theorem perm_forward (perm : xs.Perm ys)
    (h : (reduce p d xs).disposition = .promotable) :
    (reduce p d ys).disposition = .promotable := by
  obtain ⟨⟨bound, unique⟩, allPass⟩ := promotable_iff.mp h
  refine promotable_iff.mpr ⟨⟨fun x hx => bound x (perm.mem_iff.mpr hx),
    (perm.filterMap SuppliedResult.key).nodup_iff.mp unique⟩, ?_⟩
  intro c hc req
  obtain ⟨r, one, pass⟩ := allPass c hc req
  have hp : (atId ys c.checkId).Perm (atId xs c.checkId) := perm.symm.filter _
  rw [one] at hp
  exact ⟨r, List.perm_singleton.mp hp, pass⟩

/-- L6. Even invalid collections have an order-independent disposition. -/
theorem disposition_permutation_invariant (perm : xs.Perm ys) :
    (reduce p d xs).disposition = (reduce p d ys).disposition :=
  same_decision ⟨perm_forward perm, perm_forward perm.symm⟩

end Promotion
