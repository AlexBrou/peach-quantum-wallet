import PqsbSpec.Derive

/-! What is proved about the derivation, for every seed, passphrase, coin, level and index.

* `randbelow_lt`: a draw of randbelow(m) is always below m.
* `shuffle_perm`: the shuffle only reorders the cells: the result is a permutation of 0 … n − 1.
* `vault_cells_perm`: every vault's cells are a permutation of 0 … n − 1, so each secret has its own cell.
* `vault_secrets_length`: a vault has exactly n secrets.
* `vault_secrets_spaced`: any two secrets of a vault are more than 2L + 1 apart (so in particular all distinct).
* `vault_secrets_in_range`: every secret lies in [lo, hi], so L < s and s + L ≤ (q − 1) / 2.
* `vault_key_range`: the ordinary key is between 1 and q − 1.
* `vault_sound`: all of the above together, for the wallet's levels, with no other hypotheses.
* `levels_sound`: at every level, the cells leave room for the 2L + 1 buffer, a spread of at least 2²⁰⁰, and fit
  below hi.

Not proved, and not provable here: that different vaults get unrelated secrets. That rests on HMAC-SHA512 behaving like
a random function, a cryptographic assumption rather than a theorem. Nor does Lean prove the Rust code: that the Rust
wallet computes these same functions is checked by tools/compare_lean.sh, value by value. -/

namespace PqsbSpec

theorem randbelowOnce_lt {s : Stream} {m v : Nat} {s' : Stream} (h : randbelowOnce s m = (some v, s')) : v < m := by
  dsimp only [randbelowOnce] at h
  split at h
  · simp only [Prod.mk.injEq, Option.some.injEq] at h
    omega
  · simp at h

theorem randbelow_lt {m v : Nat} {s' : Stream} : ∀ {fuel : Nat} {s : Stream},
    randbelow s m fuel = (some v, s') → v < m
  | 0, _, h => by simp [randbelow] at h
  | fuel + 1, s, h => by
    unfold randbelow at h
    split at h
    · rename_i v' s'' hv
      simp only [Prod.mk.injEq, Option.some.injEq] at h
      exact h.1 ▸ randbelowOnce_lt hv
    · exact randbelow_lt h

theorem swapIfInBounds_perm (xs : Array Nat) (i j : Nat) : (xs.swapIfInBounds i j).Perm xs := by
  rw [Array.swapIfInBounds_def]
  split
  · split
    · exact Array.swap_perm ..
    · exact Array.Perm.refl _
  · exact Array.Perm.refl _

theorem shuffle_perm : ∀ {i : Nat} {order : Array Nat} {s : Stream} {o : Array Nat} {s' : Stream},
    shuffle order s i = some (o, s') → o.Perm order
  | 0, order, s, o, s', h => by
    simp only [shuffle, Option.some.injEq, Prod.mk.injEq] at h
    exact h.1 ▸ Array.Perm.refl _
  | i + 1, order, s, o, s', h => by
    unfold shuffle at h
    split at h
    · exact (shuffle_perm h).trans (swapIfInBounds_perm ..)
    · simp at h

theorem offsets_spec {spread : Nat} : ∀ {cs : List Nat} {s : Stream} {ps : List (Nat × Nat)} {s' : Stream},
    offsets s spread cs = some (ps, s') → ps.map Prod.fst = cs ∧ ∀ p ∈ ps, p.2 < spread
  | [], s, ps, s', h => by
    simp only [offsets, Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, -⟩ := h
    simp
  | c :: cs, s, ps, s', h => by
    unfold offsets at h
    split at h
    · rename_i o s1 ho
      split at h
      · rename_i rest s2 hrest
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, -⟩ := h
        have ⟨h1, h2⟩ := offsets_spec hrest
        refine ⟨by simp [h1], ?_⟩
        intro p hp
        simp only [List.mem_cons] at hp
        rcases hp with rfl | hp
        · exact randbelow_lt ho
        · exact h2 p hp
      · simp at h
    · simp at h

/-- The arithmetic core: secrets in different cells, each at most `spread − 1` into its cell, are more than
2L + 1 apart, as long as the cell is the spread plus the 2L + 1 buffer. -/
theorem spaced_of_cells {lo width spread L c c' o o' : Nat} (hw : spread + 2 * L + 1 = width) (hc : c < c')
    (ho : o < spread) : lo + c * width + o + (2 * L + 1) < lo + c' * width + o' := by
  have : c * width + width ≤ c' * width := by
    rw [← Nat.succ_mul]; exact Nat.mul_le_mul_right _ hc
  omega

/-- The relation `vault_secrets_spaced` states: x and y are more than 2L + 1 apart. -/
def Apart (L x y : Nat) : Prop := x + (2 * L + 1) < y ∨ y + (2 * L + 1) < x

/-- What `deriveVault` returns, unpacked: the cells are the shuffle's output, and the secrets come from `offsets`. -/
theorem deriveVault_spec {m : Node} {coin index : Nat} {lv : Level} {v : Vault} (h : deriveVault m coin lv index = some v) :
    ∃ order s ps s' k s'',
      shuffle (Array.range lv.n) s (lv.n - 1) = some (order, s') ∧
      offsets s' (cells lv).spread order.toList = some (ps, s'') ∧
      v.cells = order.toList ∧ v.secrets = ps.map (secretOf (cells lv)) ∧ k < q - 1 ∧ v.key = k + 1 := by
  unfold deriveVault at h
  split at h
  · simp at h
  · dsimp only at h
    split at h
    · simp at h
    · rename_i order s hs
      split at h
      · simp at h
      · rename_i ps s' hps
        split at h
        · rename_i k s'' hk
          simp only [Option.some.injEq] at h
          subst h
          exact ⟨order, _, ps, s, k, s', hs, hps, rfl, rfl, randbelow_lt hk, rfl⟩
        · simp at h

theorem vault_cells_perm {m : Node} {coin index : Nat} {lv : Level} {v : Vault} (h : deriveVault m coin lv index = some v) :
    v.cells.Perm (List.range lv.n) := by
  obtain ⟨order, _, _, _, _, _, hs, _, hc, _⟩ := deriveVault_spec h
  rw [hc]
  have := (shuffle_perm hs).toList
  simpa using this

theorem vault_secrets_length {m : Node} {coin index : Nat} {lv : Level} {v : Vault}
    (h : deriveVault m coin lv index = some v) : v.secrets.length = lv.n := by
  obtain ⟨order, _, ps, _, _, _, _, hps, hc, hsec, _⟩ := deriveVault_spec h
  have h1 := (offsets_spec hps).1
  have hl := congrArg List.length h1
  have hp := (vault_cells_perm h).length_eq
  simp only [List.length_map] at hl
  rw [hsec, List.length_map, hl, ← hc, hp, List.length_range]

theorem vault_secrets_spaced {m : Node} {coin index : Nat} {lv : Level} {v : Vault}
    (h : deriveVault m coin lv index = some v)
    (hw : (cells lv).spread + 2 * (cells lv).L + 1 = (cells lv).width) :
    v.secrets.Pairwise (Apart (cells lv).L) := by
  obtain ⟨order, _, ps, _, _, _, _, hps, hc, hsec, _⟩ := deriveVault_spec h
  have ⟨hfst, hoff⟩ := offsets_spec hps
  have hnodup : (ps.map Prod.fst).Nodup := by
    rw [hfst, ← hc]; exact (vault_cells_perm h).nodup_iff.mpr List.nodup_range
  rw [hsec, List.pairwise_map]
  rw [List.Nodup, List.pairwise_map] at hnodup
  refine hnodup.imp_of_mem ?_
  intro a b ha hb hab
  have hoa := hoff a ha
  have hob := hoff b hb
  unfold Apart secretOf
  rcases Nat.lt_or_gt_of_ne hab with hlt | hlt
  · exact Or.inl (spaced_of_cells hw hlt hoa)
  · exact Or.inr (spaced_of_cells hw hlt hob)

/-- In particular, the secrets of a vault are all different. -/
theorem vault_secrets_nodup {m : Node} {coin index : Nat} {lv : Level} {v : Vault}
    (h : deriveVault m coin lv index = some v)
    (hw : (cells lv).spread + 2 * (cells lv).L + 1 = (cells lv).width) : v.secrets.Nodup :=
  (vault_secrets_spaced h hw).imp fun hxy heq => by subst heq; unfold Apart at hxy; omega

theorem vault_secrets_in_range {m : Node} {coin index : Nat} {lv : Level} {v : Vault}
    (h : deriveVault m coin lv index = some v)
    (hw : (cells lv).spread + 2 * (cells lv).L + 1 = (cells lv).width)
    (hfit : (cells lv).lo + lv.n * (cells lv).width ≤ (cells lv).hi + 1) :
    ∀ x ∈ v.secrets, (cells lv).lo ≤ x ∧ x ≤ (cells lv).hi := by
  obtain ⟨order, _, ps, _, _, _, _, hps, hc, hsec, _⟩ := deriveVault_spec h
  have ⟨hfst, hoff⟩ := offsets_spec hps
  intro x hx
  rw [hsec, List.mem_map] at hx
  obtain ⟨p, hp, rfl⟩ := hx
  have hcell : p.1 < lv.n := by
    have : p.1 ∈ v.cells := by rw [hc, ← hfst]; exact List.mem_map_of_mem hp
    exact List.mem_range.mp ((vault_cells_perm h).mem_iff.mp this)
  have ho := hoff p hp
  have : p.1 * (cells lv).width + (cells lv).width ≤ lv.n * (cells lv).width := by
    rw [← Nat.succ_mul]; exact Nat.mul_le_mul_right _ hcell
  unfold secretOf
  omega

theorem vault_key_range {m : Node} {coin index : Nat} {lv : Level} {v : Vault}
    (h : deriveVault m coin lv index = some v) : 1 ≤ v.key ∧ v.key < q := by
  obtain ⟨_, _, _, _, k, _, _, _, _, _, hk, hkey⟩ := deriveVault_spec h
  have : 0 < q := by decide
  omega

/-- The facts about each level's numbers that the theorems above take as hypotheses, checked for all six levels:
the buffer fits (spread + 2L + 1 = width), the spread is at least 2²⁰⁰, the cells fit below hi, and every secret then
satisfies L < s and s + L ≤ (q − 1) / 2. -/
theorem levels_sound : ∀ lv ∈ levels,
    (cells lv).spread + 2 * (cells lv).L + 1 = (cells lv).width ∧
    2 ^ 200 ≤ (cells lv).spread ∧
    (cells lv).lo + lv.n * (cells lv).width ≤ (cells lv).hi + 1 ∧
    (cells lv).L < (cells lv).lo ∧ (cells lv).hi + (cells lv).L ≤ (q - 1) / 2 := by
  decide

/-- The headline: at any of the wallet's levels, for every seed, passphrase, coin and index, a vault has exactly n
secrets, each in its own cell, any two more than 2L + 1 apart (so all different), every one with L < s and
s + L ≤ (q − 1) / 2, and an ordinary key between 1 and q − 1. -/
theorem vault_sound {m : Node} {coin index : Nat} {lv : Level} {v : Vault} (hlv : lv ∈ levels)
    (h : deriveVault m coin lv index = some v) :
    v.secrets.length = lv.n ∧
    v.cells.Perm (List.range lv.n) ∧
    v.secrets.Pairwise (Apart (cells lv).L) ∧
    v.secrets.Nodup ∧
    (∀ x ∈ v.secrets, (cells lv).L < x ∧ x + (cells lv).L ≤ (q - 1) / 2) ∧
    1 ≤ v.key ∧ v.key < q := by
  obtain ⟨hw, -, hfit, hlo, hhi⟩ := levels_sound lv hlv
  refine ⟨vault_secrets_length h, vault_cells_perm h, vault_secrets_spaced h hw, vault_secrets_nodup h hw,
    fun x hx => ?_, vault_key_range h⟩
  have := vault_secrets_in_range h hw hfit x hx
  omega

end PqsbSpec
