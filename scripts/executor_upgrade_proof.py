"""Compare beta.12 profiles to beta.79 read-only account metadata.

This deliberately supports a narrowly scoped, explicit owner and single-valued
requirements. It is not a certificate for MCP grants or live tool execution.
Keep inputs in the VM; no identifiers are included in error messages.
"""

class UpgradeProofError(ValueError):
    pass


def _text(value):
    if not isinstance(value, str) or not value:
        raise UpgradeProofError('Executor account metadata has an invalid identifier')
    return value


def _records(document, name):
    records = document.get(name) if isinstance(document, dict) else None
    if not isinstance(records, list) or any(not isinstance(row, dict) for row in records):
        raise UpgradeProofError('Executor account metadata is incomplete')
    return records


def _index(document, name, fields):
    result = {}
    for row in _records(document, name):
        identifier = _text(row.get('id'))
        if identifier in result:
            raise UpgradeProofError('Duplicate Executor account or app identity')
        result[identifier] = tuple(_text(row.get(field)) for field in fields)
    return result


def require_preserved_owner_bindings(before, after, requirements, expected_subject):
    _text(expected_subject)
    fields = ('owner', 'provider', 'method')
    accounts = _index(before, 'accounts', fields)
    if accounts != _index(after, 'accounts', fields):
        raise UpgradeProofError('Executor account identity, owner, provider or method changed')
    app_fields = ('slug', 'owner')
    apps = _index(before, 'apps', app_fields)
    if not apps or apps != _index(after, 'apps', app_fields):
        raise UpgradeProofError('Executor app identity or owner changed')
    deployments = lambda inventory: {row['id']: _text(row.get('activeDeployment'))
                                      for row in _records(inventory, 'apps')}
    if deployments(before) != deployments(after):
        raise UpgradeProofError('Executor active app deployment changed')
    if _records(after, 'appLinks'):
        raise UpgradeProofError('Unexpected shared Executor app account binding')

    bindings = {}
    profiles = set()
    for profile in _records(before, 'profiles'):
        if profile.get('enabled') is not True or profile.get('status') != 'ready':
            raise UpgradeProofError('Legacy profile is not an enabled ready profile')
        app = _text(profile.get('app'))
        if (app in profiles or app not in apps or profile.get('subject') != expected_subject
                or profile.get('owner') != apps[app][1]):
            raise UpgradeProofError('Legacy profile subject or app ownership is ambiguous')
        profiles.add(app)
        selected = profile.get('accounts')
        if not isinstance(selected, dict) or not selected:
            raise UpgradeProofError('Legacy profile account selection is incomplete')
        for key, account_id in selected.items():
            _text(key)
            _text(account_id)  # A list is intentionally unsupported, even of length one.
            if account_id not in accounts:
                raise UpgradeProofError('Selected legacy account is not in the authorized inventory')
            bindings[(app, key)] = account_id

    if not bindings:
        raise UpgradeProofError('Legacy account binding inventory is empty')
    if not isinstance(requirements, dict) or set(requirements) != set(bindings):
        raise UpgradeProofError('Migrated user requirement set differs from legacy bindings')
    observed_links = [(_text(row.get('app')), _text(row.get('account')))
                      for row in _records(after, 'links')]
    if len(observed_links) != len(set(observed_links)) or set(observed_links) != {
            (app, account_id) for (app, _), account_id in bindings.items()}:
        raise UpgradeProofError('Migrated Executor app/account links differ')
    for key, account_id in bindings.items():
        row = requirements[key]
        expected = accounts[account_id]
        if (not isinstance(row, dict) or row.get('scope') != 'user'
                or row.get('requirement') != key[1]
                or row.get('provider') != expected[1] or row.get('cardinality') != 'one'):
            raise UpgradeProofError('Migrated requirement scope, provider or cardinality changed')
        links = _records(row, 'accounts')
        if any(type(link.get('linked')) is not bool for link in links):
            raise UpgradeProofError('Migrated requirement returned ambiguous links')
        selected = [link.get('account') for link in links if link['linked']]
        if len(selected) != 1 or not isinstance(selected[0], dict) or (
                selected[0].get('id') != account_id
                or tuple(selected[0].get(field) for field in fields) != expected):
            raise UpgradeProofError('Migrated requirement selects a different account')
    return len(bindings)
