// TEST ONLY: named cooperative fixture operations all acquire the identical
// exclusive outbox descriptor lease. Legacy raw APIs remain separate and do
// not cooperate; callers must never mix those into this isolated domain.
// This wrapper returns no lock capability or later repair authority.
import {withCooperativeFixtureLease} from './cooperative-fixture-lease.mjs';
import {stageVerifiedTransition,recoverVerifiedTransitionStage,finalizeVerifiedTransitionStage,reviewCooperativeVerifiedStage,reviewExternallyAttestedVerifiedStage,recordExternallyAttestedTestRepairIntent} from './verified-transition-staging.mjs';
import {readVerifiedTransitionPending} from './verified-transition-outbox.mjs';
const run=(op,args)=>withCooperativeFixtureLease(args?.outboxPath,()=>op(args));
export const stageCooperativeTransition=args=>run(stageVerifiedTransition,args);
export const recoverCooperativeTransition=args=>run(recoverVerifiedTransitionStage,args);
export const finalizeCooperativeTransition=args=>run(finalizeVerifiedTransitionStage,args);
export const readCooperativeTransitionPending=args=>run(readVerifiedTransitionPending,args);
export const reviewCooperativeTransitionStage=args=>reviewCooperativeVerifiedStage(args);

export const reviewExternallyAttestedCooperativeStage=args=>reviewExternallyAttestedVerifiedStage(args);

// Separate explicit one-use test record; never starts or repairs a writer.
export const recordCooperativeTestRepairIntent=args=>recordExternallyAttestedTestRepairIntent(args);
