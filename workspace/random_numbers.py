import random
def generate_random_numbers():
    return sorted([random.randint(1, 100) for _ in range(5)])
print(generate_random_numbers())