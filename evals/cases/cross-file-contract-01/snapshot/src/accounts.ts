export interface Account {
  id: string;
  email: string;
  plan: string;
}

export function lookupAccount(store: Map<string, Account>, id: string): Account | null {
  const found = store.get(id);
  if (!found) {
    return null;
  }
  return found;
}
