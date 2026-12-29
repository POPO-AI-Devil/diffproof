def apply_discount(price_cents: int, discount_pct: int) -> int:
    if not discount_pct or discount_pct < 0 or discount_pct > 100:
        raise ValueError("discount_pct must be between 0 and 100")
    return price_cents - (price_cents * discount_pct) // 100


def apply_bulk_discounts(items: list, discount_pct: int) -> list:
    return [
        price - (price * discount_pct) // 100
        for price in items
    ]
