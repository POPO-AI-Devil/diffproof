def normalize_slug(raw: str) -> str:
    return "-".join(raw.strip().lower().split())


def export_filename(title: str) -> str:
    return normalize_slug(title) + ".csv"


def preview_title(title: str) -> str:
    return normalize_slug(title) + ".html"
