"""Shared leading options. Leave everything after the first command untouched."""


def leading_options(tokens, target, shell, timeout, session=None):
    i = 0
    while i < len(tokens):
        key, equals, value = tokens[i].partition('=')
        if key not in ('--to', '--shell', '--timeout') and not (session is not None and key == '--session'):
            break
        if not equals:
            if i + 1 == len(tokens):
                break
            i += 1
            value = tokens[i]
        if key == '--to':
            target = value
        elif key == '--shell':
            shell = value
        elif key == '--timeout':
            timeout = float(value)
        else:
            session = value
        i += 1
    return i, target, shell, timeout, session
