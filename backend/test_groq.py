import os
from dotenv import load_dotenv
from groq import Groq

load_dotenv()

key = os.getenv("GROQ_API_KEY")

print("Key found:", bool(key))
print("Key starts with:", key[:4] if key else "NONE")

client = Groq(api_key=key)

models = client.models.list()

print("\nGroq connection successful!")
print("Available models:")

for model in models.data:
    print("-", model.id)