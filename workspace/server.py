import os
print(os.getcwd())
try:
    with open('./server.py', 'r') as f:
        print(f.read())
except FileNotFoundError:
    print('File not found')
finally:
    print('Execution completed')