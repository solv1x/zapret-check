def normalize(text: str) -> str:
    """ToLower + удаление пробелов, подчёркиваний, дефисов."""
    if not text:
        return ""
    return "".join(
        ch.lower()
        for ch in text
        if ch not in (" ", "_", "-")
    )