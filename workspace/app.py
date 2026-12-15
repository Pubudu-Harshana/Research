import os
# Define the file path using an absolute path
file_path = os.path.abspath('./app.py')
try:
    # Attempt to open and execute the file
    with open(file_path, 'r') as f:
        code = f.read()
    exec(code)
except FileNotFoundError:
    print(f'Error: File {file_path} does not exist.')
except Exception as e:
    print(f'An error occurred: {e}')