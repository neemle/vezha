import re, os

root = '/t/tip/rust-backend/crates/vezha-backend/src/grpc_modes'
for f in ['hub_commands.rs', 'hub_types.rs', 'tunnel_guard.rs']:
    s = open(os.path.join(root, f)).read()
    for m in re.finditer(r'warn!\(', s):
        i = m.end()
        d = 1
        in_str = False
        j = i
        while d:
            c = s[j]
            if in_str:
                if c == '\\':
                    j += 1
                elif c == '"':
                    in_str = False
            else:
                if c == '"':
                    in_str = True
                elif c == '(':
                    d += 1
                elif c == ')':
                    d -= 1
            j += 1
        call = s[m.start():j]
        print(f, '::', ' '.join(call.split()))
