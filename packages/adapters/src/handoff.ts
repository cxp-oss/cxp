/**
 * Sub-agent handoff enforcement: strictly monotonic delegation attenuation.
 *
 * A child agent can only receive a scope that is a subset of the parent grant,
 * with an equal-or-shorter validity window. Widening attempts throw before any
 * handoff signature is produced; every downstream tool call still verifies the
 * full cryptographically signed chain inside the gate.
 */
import {
  attenuateDelegation,
  delegationGrantSha256,
  verifyDelegationChain,
  type CapabilityScope,
  type CxpPrivateKey,
  type DelegationGrant,
  type PrincipalDirectory,
} from "../../gate/src/index.ts";

export interface SubAgentHandoffInput {
  readonly parentPrivateKey: CxpPrivateKey;
  readonly parentChain: readonly DelegationGrant[];
  readonly childKid: string;
  readonly childScope: CapabilityScope;
  readonly grantId?: string;
  readonly notBefore?: string;
  readonly expiresAt?: string;
}

export interface SubAgentHandoffResult {
  readonly chain: readonly DelegationGrant[];
  readonly childGrant: DelegationGrant;
  readonly parentGrant: DelegationGrant;
}

/**
 * Attenuates a parent delegation chain for a sub-agent. Throws fail-closed on
 * any scope widening, expiry extension, or dropped argument constraint.
 */
export function attenuateSubAgentHandoff(input: SubAgentHandoffInput): SubAgentHandoffResult {
  if (input.parentChain.length === 0) {
    throw new Error("subagent_handoff_requires_parent_chain");
  }
  const parentGrant = input.parentChain[input.parentChain.length - 1]!;
  if (parentGrant.body.subject_kid !== input.parentPrivateKey.kid) {
    throw new Error("subagent_handoff_signer_mismatch");
  }
  const chain = attenuateDelegation(input.parentPrivateKey, input.parentChain, {
    subjectKid: input.childKid,
    scope: input.childScope,
    ...(input.grantId !== undefined ? { grantId: input.grantId } : {}),
    ...(input.notBefore !== undefined ? { notBefore: input.notBefore } : {}),
    ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
  });
  return {
    chain,
    childGrant: chain[chain.length - 1]!,
    parentGrant,
  };
}

export interface HandoffVerificationResult {
  readonly valid: boolean;
  readonly error?: string;
}

/**
 * Verifies that a child chain is a strict cryptographic attenuation of a known
 * parent chain. Fails closed without a PrincipalDirectory: verifies the full
 * prefix equality (body + signatures) and every extended hop's linkage,
 * monotonic attenuation, algorithm profile, key epoch, expiry, and signature.
 */
export function verifySubAgentHandoff(
  parentChain: readonly DelegationGrant[],
  childChain: readonly DelegationGrant[],
  directory?: PrincipalDirectory,
  options: { readonly now?: string } = {}
): HandoffVerificationResult {
  if (parentChain.length === 0) return { valid: false, error: "missing_parent_chain" };
  if (childChain.length <= parentChain.length) {
    return { valid: false, error: "handoff_did_not_extend_chain" };
  }
  for (let i = 0; i < parentChain.length; i++) {
    const parentGrant = parentChain[i];
    const childGrant = childChain[i];
    if (
      parentGrant === undefined ||
      childGrant === undefined ||
      parentGrant.body.grant_id !== childGrant.body.grant_id ||
      delegationGrantSha256(parentGrant) !== delegationGrantSha256(childGrant)
    ) {
      return { valid: false, error: "handoff_chain_prefix_mismatch" };
    }
  }
  if (directory === undefined) {
    return { valid: false, error: "missing_principal_directory" };
  }
  const verified = verifyDelegationChain(childChain, directory, options);
  if (!verified.valid) {
    return { valid: false, error: verified.error ?? "delegation_verification_failed" };
  }
  return { valid: true };
}
