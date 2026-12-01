export function reservation(used: bigint, existing: bigint, requested: bigint, cap: bigint, allowNew: boolean) {
  if (requested <= 0n || cap <= 0n || used > cap) return null;
  if (existing >= requested) return { total: used, amount: existing };
  if (!allowNew || used + requested - existing > cap) return null;
  return { total: used + requested - existing, amount: requested };
}
