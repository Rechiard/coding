import re

with open(r'E:\vibeCoding\mdns\client_test.go', 'r', encoding='utf-8-sig', newline='\n') as f:
    content = f.read()

# Fix: the bytes [0x00, 0x01, 0x00, 0x00] (ANCount=256 in big-endian, but we want ANCount=1)
# Should be: [0x00, 0x00, 0x00, 0x01] -> QDCount=0, ANCount=1
# Current wrong: [0x00, 0x00, 0x01, 0x00] -> QDCount=0, ANCount=256

# Pattern to find the wrong header
# In Go source: {0x00, 0x00, 0x81, 0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00}
# Should be:      {0x00, 0x00, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}

old = '0x00, 0x00, 0x81, 0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00'
new = '0x00, 0x00, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00'

count = content.count(old)
print(f'Found {count} occurrences of wrong header')

if count > 0:
    content = content.replace(old, new)
    with open(r'E:\vibeCoding\mdns\client_test.go', 'w', encoding='utf-8', newline='\n') as f:
        f.write(content)
    print(f'Fixed {count} header(s)')

    # Verify
    with open(r'E:\vibeCoding\mdns\client_test.go', 'r', encoding='utf-8-sig') as f:
        verify = f.read()
    count_after = verify.count(old)
    count_new = verify.count(new)
    print(f'After fix: wrong header count={count_after}, correct header count={count_new}')
else:
    print('No occurrences found - may already be correct or format differs')
