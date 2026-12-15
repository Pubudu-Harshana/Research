import os

def deploy():
    # Create a new directory if it doesn't exist
    dir_path = 'deploy'
    try:
        os.mkdir(dir_path)
        print(f'Created directory: {dir_path}')
    except FileExistsError:
        pass

    # Change into the newly created directory
    os.chdir(dir_path)
    print('Inside deploy directory')

    # Try to execute the script again, assuming it was moved or renamed
    try:
        import sys
        if __name__ == '__main__':
            sys.exit(0)
    except ImportError:
        pass
    \
    # If all else fails, print an error message
    print('Error: File not found')

deploy()