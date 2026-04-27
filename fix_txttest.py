with open(r'E:\vibeCoding\mdns\types_test.go', 'r', encoding='utf-8-sig') as f:
    lines = f.readlines()

lines[71] = '\t\t\twant:   "model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214,accessType=https,accessPort=86",\n'

with open(r'E:\vibeCoding\mdns\types_test.go', 'w', encoding='utf-8', newline='\n') as f:
    f.writelines(lines)

print(f'Updated line 71')
