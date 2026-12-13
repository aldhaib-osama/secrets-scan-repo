"""A file with nothing sensitive in it."""

def greet(name):
    return "hello, %s" % name


if __name__ == "__main__":
    print(greet("world"))
