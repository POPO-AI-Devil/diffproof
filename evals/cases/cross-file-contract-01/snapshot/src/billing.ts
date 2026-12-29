import { Account, lookupAccount } from "./accounts";

export function formatInvoiceHeader(store: Map<string, Account>, accountId: string): string {
  // Untouched caller outside diff: assumes lookupAccount never returns null.
  const { email, plan } = lookupAccount(store, accountId) as any;
  return `${email} (${plan})`;
}
