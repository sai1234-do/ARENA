# test_arena_pipeline.py

from pathlib import Path

from arena_pipeline import run_arena


# Current project used for the controlled ARENA test.
PROJECT_PATH = Path(__file__).resolve().parent


print("\nStarting ARENA autonomous pipeline...\n")


result = run_arena(
    str(PROJECT_PATH)
)


print("\n\n============================================================")
print("                    TEST RESULT")
print("============================================================")

print(
    f"ARENA STATUS: "
    f"{result.get('status', 'UNKNOWN')}"
)

print("============================================================")