def predict(value):
    return value * 2


def process_user_input(value):
    return predict(value)


if __name__ == "__main__":
    print(process_user_input(5))