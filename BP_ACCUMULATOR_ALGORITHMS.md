# Bilinear Pairing Accumulator Algorithms

This document summarizes the main bilinear-accumulator algorithms used in the repository. The notation follows Nguyen 2005, Damgard-Triandopoulos 2008, and Srinivasan et al. 2022, while staying consistent with the code.

## 1. Notation and Setting

Let:

- $p$ be the scalar-field modulus, and let $\mathbb{F}_p$ be the corresponding finite field.
- $G_1, G_2, G_T$ be bilinear groups of order $p$.
- $e : G_1 \times G_2 \to G_T$ be a non-degenerate bilinear pairing.
- $g_1 \in G_1$ and $g_2 \in G_2$ be generators.
- $s \xleftarrow{\$} \mathbb{F}_p$ be the trusted-setup trapdoor.

For a set $X = \{x_1,\dots,x_n\} \subseteq \mathbb{F}_p$, define the characteristic polynomial

$$
f_X(T)=\prod_{x\in X}(T+x).
$$

The accumulator digest is

$$
A_X=[f_X(s)]_1 \in G_1.
$$

Here $[\cdot]_1$ denotes exponentiation in $G_1$ and $[\cdot]_2$ denotes exponentiation in $G_2$.

## 2. Setup

The public-parameter generation algorithm is:

1. Sample $s \xleftarrow{\$} \mathbb{F}_p$.
2. Publish

$$
\mathrm{pp}=
\left(
g_1,g_2,
[s^0]_1,[s^1]_1,\dots,[s^t]_1,
[s^0]_2,[s^1]_2,\dots,[s^t]_2
\right),
$$

where $t$ is the maximum supported set size.

Code:

- `NewParams`
- `NewAccumulator`
- `NewParamsWithTrapdoor` / `NewAccumulatorWithTrapdoor` are test-only constructors

## 3. Commit / Digest

For a set $X$,

$$
f_X(T)=\prod_{x\in X}(T+x),\qquad
A_X=[f_X(s)]_1.
$$

For the empty set,

$$
f_{\varnothing}(T)=1,\qquad A_{\varnothing}=[1]_1=g_1.
$$

Code:

- `Commit`
- `CommitWithTau`

## 4. Single-Element Membership Proof

For $y \in X$, define

$$
w_y(T)=\frac{f_X(T)}{T+y}.
$$

The proof is

$$
\pi_y=[w_y(s)]_1.
$$

Verification checks

$$
e(\pi_y,[s+y]_2)=e(A_X,g_2),
$$

because

$$
w_y(s)(s+y)=f_X(s).
$$

Code:

- `MemProve`
- `VerifyMemProof`

## 5. Batch Membership Proof

For a query subset $I=\{y_1,\dots,y_m\}\subseteq X$, define

$$
f_I(T)=\prod_{y\in I}(T+y),
\qquad
w_I(T)=\frac{f_X(T)}{f_I(T)}.
$$

The proof is

$$
\pi_I=[w_I(s)]_1.
$$

Verification checks

$$
e(\pi_I,[f_I(s)]_2)=e(A_X,g_2).
$$

Code:

- `MemProveForMultipleElements`
- `BatchMemProve`
- `BatchMemVerify`

Implementation note:

- The minimal proof seen by a verifier is only $\pi_I=[w_I(s)]_1$.
- If the proof holder wants to update the proof later without knowing $s$, the local witness polynomial $w_I(T)$ must also be retained.
- In code, `MemProof.WitnessPolynomial` is auxiliary local state for updates, not part of the minimal public proof object.

## 6. Single-Element Non-Membership Proof

For $y \notin X$, we have $f_X(-y)\neq 0$. Divide $f_X(T)$ by $T+y$:

$$
f_X(T)=q_y(T)(T+y)+r_y,
\qquad
r_y=f_X(-y)\neq 0.
$$

Define

$$
\alpha_y=r_y^{-1},
\qquad
\beta_y(T)=-\alpha_y q_y(T).
$$

Then

$$
\alpha_y f_X(T)+\beta_y(T)(T+y)=1.
$$

The proof is

$$
\pi_y^{\mathsf{nm}}=\left([\alpha_y]_2,\;[\beta_y(s)]_1\right).
$$

Verification checks

$$
e(A_X,[\alpha_y]_2)\cdot e([\beta_y(s)]_1,[s+y]_2)=e(g_1,g_2).
$$

Code:

- `NonMemProve`
- `VerifyNonMemProof`

Implementation note:

- The minimal public proof is $\left([\alpha_y]_2,[\beta_y(s)]_1\right)$.
- For future updates, the proof holder must also keep $\alpha_y$ locally.
- In code, `NonMemProof.AlphaPolynomial` stores that local update state.

## 7. Batch Non-Membership Proof

For a query set $I=\{y_1,\dots,y_m\}$ with $I\cap X=\varnothing$, define

$$
f_I(T)=\prod_{y\in I}(T+y).
$$

Since $\gcd(f_X,f_I)=1$, there exist polynomials $\alpha_I(T)$ and $\beta_I(T)$ such that

$$
\alpha_I(T)f_X(T)+\beta_I(T)f_I(T)=1.
$$

The proof is

$$
\pi_I^{\mathsf{nm}}=
\left(
[\alpha_I(s)]_2,\;
[\beta_I(s)]_1
\right).
$$

Verification checks

$$
e(A_X,[\alpha_I(s)]_2)\cdot e([\beta_I(s)]_1,[f_I(s)]_2)=e(g_1,g_2).
$$

The pair $(\alpha_I,\beta_I)$ can be computed using the polynomial extended Euclidean algorithm.

Code:

- `NonMemProveForMultipleElements`
- `BatchNonMemProve`
- `BatchNonMemVerify`

Implementation note:

- The minimal verifier-facing proof is still only $\left([\alpha_I(s)]_2,[\beta_I(s)]_1\right)$.
- Later updates require the proof holder to retain $\alpha_I(T)$ locally.

## 8. Membership Aggregation

Srinivasan et al. 2022 show how to aggregate multiple single-element membership proofs into one batch proof.

Let $I=\{y_1,\dots,y_m\}\subseteq X$, and let the single-element proofs be

$$
\pi_{y_i}=[w_{y_i}(s)]_1.
$$

Define

$$
f_I(T)=\prod_{i=1}^m(T+y_i),
\qquad
c_i=\frac{1}{f_I'(-y_i)}.
$$

Then the aggregated proof is

$$
\pi_I=\sum_{i=1}^m c_i\pi_{y_i}
=\left[\sum_{i=1}^m c_i w_{y_i}(s)\right]_1.
$$

This works because

$$
\sum_{i=1}^m c_i\frac{f_I(T)}{T+y_i}=1.
$$

Code:

- `AggregateMembershipProofs`

## 9. Non-Membership Aggregation

For pairwise distinct elements $I=\{y_1,\dots,y_m\}$, all outside $X$, suppose the single-element non-membership proofs satisfy

$$
\alpha_i f_X(T)+\beta_i(T)(T+y_i)=1.
$$

Define

$$
f_I(T)=\prod_{i=1}^m(T+y_i),
\qquad
Y_i(T)=\frac{f_I(T)}{T+y_i},
\qquad
c_i=\frac{1}{f_I'(-y_i)}.
$$

Then set

$$
\alpha_I(T)=\sum_{i=1}^m \alpha_i c_i Y_i(T),
\qquad
\beta_I(T)=\sum_{i=1}^m c_i \beta_i(T).
$$

These satisfy

$$
\alpha_I(T)f_X(T)+\beta_I(T)f_I(T)=1.
$$

Hence the aggregated batch non-membership proof is

$$
\pi_I^{\mathsf{nm}}=
\left(
[\alpha_I(s)]_2,\;
[\beta_I(s)]_1
\right).
$$

Code:

- `AggregateNonMembershipProofs`

## 10. Dynamic Updates

The implementation packages update metadata into an `UpdateMessage`. Conceptually, it is an ordered sequence

$$
\mathsf{msg}=(e_1,\dots,e_k),
\qquad
e_i\in\{\mathsf{add}(z_i),\mathsf{del}(z_i)\},
$$

and each event also records the corresponding digests

$$
(A_{i-1},A_i).
$$

This lets a proof holder update a proof from:

- the old proof
- locally retained auxiliary state such as $w_I(T)$ or $\alpha_I(T)$
- the update message

without re-materializing the full set.

### 10.1 Add

Adding $z \notin X$ gives

$$
f_{X\cup\{z\}}(T)=(T+z)f_X(T),
\qquad
A_{X\cup\{z\}}=[(s+z)f_X(s)]_1.
$$

Code:

- `Add`
- `AddBatch`

### 10.2 Delete

Deleting $z \in X$ gives

$$
f_{X\setminus\{z\}}(T)=\frac{f_X(T)}{T+z}.
$$

Code:

- `Delete`
- `DeleteBatch`

## 11. Membership-Proof Updates

Let $I\subseteq X$ and let the batch membership proof use the witness polynomial

$$
w_I(T)=\frac{f_X(T)}{f_I(T)},
\qquad
\pi_I=[w_I(s)]_1.
$$

### 11.1 Update After an Addition

If $z \notin I$ is added, then

$$
f_{X'}(T)=(T+z)f_X(T),
$$

so

$$
w_I'(T)=\frac{f_{X'}(T)}{f_I(T)}=(T+z)w_I(T).
$$

Therefore

$$
\pi_I'=[w_I'(s)]_1.
$$

### 11.2 Update After a Deletion

If $z \in X\setminus I$ is deleted, then

$$
f_{X'}(T)=\frac{f_X(T)}{T+z}.
$$

Since $z\notin I$, the factor $(T+z)$ still divides $w_I(T)$, so

$$
w_I'(T)=\frac{w_I(T)}{T+z},
\qquad
\pi_I'=[w_I'(s)]_1.
$$

### 11.3 Closed Form in the Single-Element Case

When $I=\{y\}$ and $f_I(T)=T+y$ is linear, the update can also be expressed directly in group form.

Addition of $z\neq y$:

$$
\pi_y'=A_X+(z-y)\pi_y.
$$

Deletion of $z\in X\setminus\{y\}$:

$$
\pi_y'=\frac{\pi_y-A_{X\setminus\{z\}}}{z-y}.
$$

These are special cases of the more general witness-polynomial update.

### 11.4 Multiple Additions / Deletions

For an update message

$$
\mathsf{msg}=(e_1,\dots,e_k),
$$

the current implementation updates by ordered iteration:

$$
w_I^{(i)}\leftarrow \mathsf{UpdMem}(w_I^{(i-1)},e_i),
\qquad i=1,\dots,k.
$$

So:

- `UpdateMembershipProofAfterAdditions` is not a separate closed-form formula; it applies the single-step update repeatedly.
- `UpdateMembershipProofAfterDeletions` is handled the same way.

Code:

- `UpdateMembershipProof`
- `UpdateMembershipProofAfterAddition`
- `UpdateMembershipProofAfterAdditions`
- `UpdateMembershipProofAfterDeletion`
- `UpdateMembershipProofAfterDeletions`

## 12. Non-Membership-Proof Updates

Let $I\cap X=\varnothing$, and suppose

$$
\alpha_I(T)f_X(T)+\beta_I(T)f_I(T)=1.
$$

### 12.1 Update After an Addition

If $z \notin I$ is added, then

$$
f_{X'}(T)=(T+z)f_X(T).
$$

To maintain

$$
\alpha_I'(T)f_{X'}(T)+\beta_I'(T)f_I(T)=1,
$$

define

$$
C=\frac{\alpha_I(-z)}{f_I(-z)}.
$$

Since $z\notin I$, we have $f_I(-z)\neq 0$. Then set

$$
\alpha_I'(T)=\frac{\alpha_I(T)-C f_I(T)}{T+z},
\qquad
\beta_I'(T)=\beta_I(T)+C f_X(T).
$$

These satisfy the required Bezout identity for the updated accumulator.

At the commitment level:

$$
[\alpha_I'(s)]_2
$$

is recomputed from the updated polynomial, and

$$
[\beta_I'(s)]_1=[\beta_I(s)]_1 + C A_X.
$$

### 12.2 Update After a Deletion

If $z\in X$ is deleted and

$$
f_X(T)=(T+z)f_{X'}(T),
$$

then one valid updated pair is

$$
\alpha_I'(T)=(T+z)\alpha_I(T),
\qquad
\beta_I'(T)=\beta_I(T).
$$

Indeed,

$$
\alpha_I'(T)f_{X'}(T)+\beta_I'(T)f_I(T)
=(T+z)\alpha_I(T)f_{X'}(T)+\beta_I(T)f_I(T)
=\alpha_I(T)f_X(T)+\beta_I(T)f_I(T)=1.
$$

So for deletions:

- the $G_2$ commitment is recomputed from $(T+z)\alpha_I(T)$
- the $G_1$ commitment to $\beta_I(s)$ remains unchanged

### 12.3 Single-Element Compression

When $I=\{y\}$ and one wants $\alpha$ to stay constant-degree, the classical single-element closed forms can still be recovered. The current implementation does not special-case that path for general updates; it uses the unified polynomial update rules above.

As a result, after several deletions the stored `AlphaPolynomial` may have degree greater than zero even for a single-element query, while the resulting proof remains valid.

### 12.4 Multiple Additions / Deletions

For an update message

$$
\mathsf{msg}=(e_1,\dots,e_k),
$$

the implementation again applies ordered single-step updates:

$$
(\alpha_I^{(i)},\beta_I^{(i)})
\leftarrow
\mathsf{UpdNonMem}\bigl((\alpha_I^{(i-1)},\beta_I^{(i-1)}),e_i\bigr),
\qquad i=1,\dots,k.
$$

So:

- `UpdateNonMembershipProofAfterAdditions` iterates the single-step addition update.
- `UpdateNonMembershipProofAfterDeletions` iterates the single-step deletion update.

Code:

- `UpdateNonMembershipProof`
- `UpdateNonMembershipProofAfterAddition`
- `UpdateNonMembershipProofAfterAdditions`
- `UpdateNonMembershipProofAfterDeletion`
- `UpdateNonMembershipProofAfterDeletions`

## 13. Zero-Knowledge Batch Proofs

Srinivasan et al. 2022 build zero-knowledge layers on top of the batch proof relations above.

### 13.1 Subset Commitment

For the batch query polynomial

$$
f_I(T)=\prod_{y\in I}(T+y),
$$

use a randomized commitment

$$
C_I=h_2^r\cdot g_2^{f_I(s)}.
$$

The verifier sees $(\mathrm{pp},C_I,A_X)$ rather than the query set in the clear.

### 13.2 Zero-Knowledge Membership Relation

Prove knowledge of $(\pi_I,r)$ such that

$$
C_I=h_2^r g_2^{f_I(s)}
$$

and

$$
e(\pi_I,C_I)\cdot e(\pi_I,h_2)^{-r}=e(A_X,g_2).
$$

This is the paper's relation $R_{\mathsf{mem.init}}$, before the additional blinding and consistency checks used for the final zero-knowledge construction.

### 13.3 Zero-Knowledge Non-Membership Relation

Prove knowledge of $((A,B),r)$ such that

$$
C_I=h_2^r g_2^{f_I(s)}
$$

and

$$
e(A_X,A)\cdot e(B,C_I)\cdot e(B,h_2)^{-r}=e(g_1,g_2).
$$

This is the paper's relation $R_{\mathsf{nonmem.init}}$.

### 13.4 Degree Check

To prove that the hidden query set has size at least or exactly $d$, the protocol additionally proves a degree constraint such as

$$
f_I(T)=T^d+f(T),\qquad \deg(f)\le d-1.
$$

This corresponds to the relation $R_{\mathsf{degcheck}}$ in the paper.

## 14. Coverage of the Current Repository

Implemented:

- setup and commit
- single-element and batch membership proofs
- single-element and batch non-membership proofs
- membership and non-membership aggregation
- dynamic add / delete
- `UpdateMessage`-based membership-proof updates
- `UpdateMessage`-based non-membership-proof updates
- batch membership-proof updates with locally retained `WitnessPolynomial`
- batch non-membership-proof updates with locally retained `AlphaPolynomial`

Not implemented:

- the full Section 7 zero-knowledge protocol stack from Srinivasan et al. 2022
- PoE-related optimizations

## 15. References

1. Lan Nguyen. *Accumulators from Bilinear Pairings and Applications to ID-Based Ring Signatures and Group Membership Revocation*. CT-RSA 2005.
2. Ivan Damgard and Nikos Triandopoulos. *Supporting Non-membership Proofs with Bilinear-map Accumulators*. 2008.
3. Shravan Srinivasan, Ioanna Karantaidou, Foteini Baldimtsi, and Charalampos Papamanthou. *Batching, Aggregation, and Zero-Knowledge Proofs in Bilinear Accumulators*. CCS 2022.
