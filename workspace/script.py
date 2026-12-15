import random
import sys
# Generate a list of 5 random numbers
random_numbers = [random.randint(0, 100) for _ in range(5)]
# Sort the list in ascending order
sorted_numbers = sorted(random_numbers)
# Print the sorted list
print(sorted_numbers)