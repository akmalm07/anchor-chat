import { DurableObject } from "cloudflare:workers";
import { reservation } from "./budget-policy";

export class SponsorBudgetDO extends DurableObject {
  authorize(sender: string, amountWei: string, capWei: string, allowNew: boolean) {
    return this.ctx.storage.transactionSync(() => {
      const kv = this.ctx.storage.kv;
      const used = kv.get<string>("total");
      const existing = kv.get<string>(sender);
      const decision = reservation(BigInt(used ?? "0"), BigInt(existing ?? "0"), BigInt(amountWei), BigInt(capWei), allowNew);
      if (!decision) return false;
      if (decision.total !== BigInt(used ?? "0")) {
        kv.put("total", decision.total.toString());
        kv.put(sender, decision.amount.toString());
      }
      return true;
    });
  }
}
