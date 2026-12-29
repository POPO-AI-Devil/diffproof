def debit_wallet(db, user_id: str, amount_cents: int) -> int:
    if amount_cents <= 0:
        raise ValueError("amount must be positive")

    row = db.query_one("SELECT balance_cents FROM wallets WHERE user_id = %s", (user_id,))
    if row is None or row["balance_cents"] < amount_cents:
        raise ValueError("insufficient funds")

    new_balance = row["balance_cents"] - amount_cents
    db.execute(
        "UPDATE wallets SET balance_cents = %s WHERE user_id = %s",
        (new_balance, user_id),
    )
    db.execute("INSERT INTO ledger (user_id, delta_cents) VALUES (%s, %s)", (user_id, -amount_cents))
    return new_balance
