"""Delete only the Hagezi Pro++ resources managed by this project."""
from update_gateway import ACCOUNT_ID, TOKEN, BASE_URL, LIST_PREFIX, POLICY_NAME, all_items, request_json, session


def main() -> None:
    if not ACCOUNT_ID or not TOKEN:
        raise RuntimeError("Missing CLOUDFLARE_ACCOUNT_ID or CLOUDFLARE_API_TOKEN")
    s = session()
    for rule in all_items(s, "/rules"):
        if rule.get("name") == POLICY_NAME:
            request_json(s, "DELETE", f"/rules/{rule['id']}")
    for item in all_items(s, "/lists"):
        if item.get("name", "").startswith(LIST_PREFIX):
            request_json(s, "DELETE", f"/lists/{item['id']}")


if __name__ == "__main__":
    main()
