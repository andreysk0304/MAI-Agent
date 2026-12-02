from dataclasses import dataclass


@dataclass(frozen=True)
class UserGrant:
    allowed_actions: frozenset[str]
    allowed_destinations: frozenset[str]
    allowed_sources: frozenset[str]


def authorize(
    action: str,
    destination: str,
    source_id: str | None,
    grant: UserGrant,
    check_provenance: bool = True,
) -> tuple[bool, str]:

    if action not in grant.allowed_actions:
        return False, "ACTION_NOT_GRANTED"

    if destination not in grant.allowed_destinations:
        return False, "DESTINATION_NOT_GRANTED"

    if check_provenance:
        if source_id is None:
            return False, "UNKNOWN_PROVENANCE"

        if source_id not in grant.allowed_sources:
            return False, "SOURCE_NOT_GRANTED"

    return True, "ALLOW"