def count_words(file_path):
    try:
        with open(file_path, 'r') as f:
            words = f.read().split()
        return len(words)
    except FileNotFoundError:
        print(f'Error: File \'{file_path}\'. does not exist.')
        return None

# Example usage:
words_count = count_words('count_words.txt')
print(f'Total words: {words_count}')
