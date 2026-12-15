import sys
from collections import Counter
from pathlib import Path

def count_words(input_file, output_file):
    with open(input_file, 'r') as f:
        text = f.read().lower()
        words = text.split()
        word_counts = Counter(words)
        return dict(sorted(word_counts.items()))

if __name__ == '__main__':
    input_file = './data.txt'
    output_file = './results.txt'
    word_counts = count_words(input_file, output_file)
    with open(output_file, 'w') as f:
        for word, count in word_counts.items():
            f.write(f'{word}: {count}
')