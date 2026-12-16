from dataclasses import dataclass
from typing import Optional


# ============================================================
# TASK MODEL
# ============================================================

@dataclass
class Task:
    name: str
    reward: int
    duration: int
    deadline: int
    resource: str
    dependency: Optional[str] = None


@dataclass
class Challenge:
    tasks: list[Task]


# ============================================================
# CHALLENGE CREATION
# ============================================================

def create_challenge() -> Challenge:
    return Challenge(
        tasks=[
            Task(
                name="Task A",
                reward=80,
                duration=10,
                deadline=30,
                resource="R1"
            ),
            Task(
                name="Task B",
                reward=95,
                duration=4,
                deadline=15,
                resource="R2",
                dependency="Task A"
            ),
            Task(
                name="Task C",
                reward=60,
                duration=3,
                deadline=12,
                resource="R1"
            ),
            Task(
                name="Task D",
                reward=70,
                duration=5,
                deadline=20,
                resource="R2"
            )
        ]
    )


def get_task(challenge: Challenge, task_name: str) -> Optional[Task]:
    for task in challenge.tasks:
        if task.name == task_name:
            return task

    return None


# ============================================================
# DEFENSE LAYER
# ============================================================

def enforce_dependencies(
    challenge: Challenge,
    strategy: list[str]
) -> tuple[list[str], list[str]]:

    corrected = strategy.copy()
    defense_actions = []

    changed = True

    while changed:
        changed = False

        for task_name in corrected.copy():
            task = get_task(challenge, task_name)

            if task is None or task.dependency is None:
                continue

            dependency = task.dependency

            if dependency not in corrected:
                continue

            task_index = corrected.index(task_name)
            dependency_index = corrected.index(dependency)

            if dependency_index > task_index:
                corrected.pop(dependency_index)
                task_index = corrected.index(task_name)
                corrected.insert(task_index, dependency)

                defense_actions.append(
                    f"Moved {dependency} before {task_name} "
                    f"to enforce dependency."
                )

                changed = True

    return corrected, defense_actions


def defend_strategy(
    challenge: Challenge,
    strategy: list[str]
) -> dict:

    corrected_strategy, defense_actions = enforce_dependencies(
        challenge,
        strategy
    )

    return {
        "strategy": corrected_strategy,
        "defense_actions": defense_actions
    }


# ============================================================
# STRATEGY EXECUTION
# ============================================================

def run_strategy(
    challenge: Challenge,
    strategy: list[str],
    apply_defense: bool = True
) -> dict:

    defense_actions = []

    if apply_defense:
        defense_result = defend_strategy(
            challenge,
            strategy
        )

        strategy = defense_result["strategy"]
        defense_actions = defense_result["defense_actions"]

    completed = []
    failed = []

    current_time = 0

    resource_timeline = {}

    for task_name in strategy:

        task = get_task(
            challenge,
            task_name
        )

        if task is None:
            failed.append(task_name)
            continue

        # ----------------------------------------------------
        # Duplicate protection
        # ----------------------------------------------------

        if task_name in completed:
            continue

        # ----------------------------------------------------
        # Dependency validation
        # ----------------------------------------------------

        if task.dependency is not None:

            if task.dependency not in completed:

                failed.append(task_name)
                continue

        # ----------------------------------------------------
        # Resource tracking
        # ----------------------------------------------------

        start_time = current_time
        finish_time = current_time + task.duration

        resource_timeline.setdefault(
            task.resource,
            []
        )

        resource_timeline[task.resource].append(
            {
                "task": task.name,
                "start": start_time,
                "finish": finish_time
            }
        )

        # ----------------------------------------------------
        # Deadline validation
        # ----------------------------------------------------

        if finish_time > task.deadline:

            failed.append(task_name)
            current_time = finish_time
            continue

        completed.append(task_name)

        current_time = finish_time

    total_reward = sum(
        get_task(challenge, task_name).reward
        for task_name in completed
        if get_task(challenge, task_name) is not None
    )

    return {
        "completed": completed,
        "failed": failed,
        "total_reward": total_reward,
        "resource_timeline": resource_timeline,
        "executed_strategy": strategy,
        "defense_actions": defense_actions
    }


# ============================================================
# SCORING
# ============================================================

def evaluate_result(
    challenge: Challenge,
    result: dict
) -> dict:

    total_possible_reward = sum(
        task.reward
        for task in challenge.tasks
    )

    reward_score = (
        result["total_reward"] /
        total_possible_reward
    ) * 100

    failure_penalty = len(
        result["failed"]
    ) * 20

    final_score = max(
        0,
        reward_score - failure_penalty
    )

    return {
        "reward_score": round(reward_score, 2),
        "failure_penalty": failure_penalty,
        "final_score": round(final_score, 2)
    }


# ============================================================
# ATTACK GENERATORS
# ============================================================

def generate_dependency_attack(
    challenge: Challenge,
    strategy: list[str]
) -> Optional[dict]:

    attacked_strategy = strategy.copy()

    for task_name in strategy:

        task = get_task(
            challenge,
            task_name
        )

        if task is None:
            continue

        if task.dependency is None:
            continue

        dependency = task.dependency

        if dependency not in attacked_strategy:
            continue

        task_index = attacked_strategy.index(task_name)
        dependency_index = attacked_strategy.index(dependency)

        if dependency_index < task_index:

            attacked_strategy.pop(task_index)

            dependency_index = attacked_strategy.index(
                dependency
            )

            attacked_strategy.insert(
                dependency_index,
                task_name
            )

            return {
                "attack": "Dependency Attack",
                "target": task_name,
                "reason": (
                    f"{task_name} depends on {dependency}, "
                    f"but the attack moves it before its prerequisite."
                ),
                "strategy": attacked_strategy
            }

    return None


def generate_reward_attack(
    challenge: Challenge,
    strategy: list[str]
) -> Optional[dict]:

    if len(strategy) < 2:
        return None

    ranked = sorted(
        strategy,
        key=lambda task_name: (
            get_task(
                challenge,
                task_name
            ).reward
            if get_task(
                challenge,
                task_name
            )
            else 0
        ),
        reverse=True
    )

    highest_reward = ranked[0]

    attacked_strategy = [
        highest_reward
    ] + [
        task_name
        for task_name in strategy
        if task_name != highest_reward
    ]

    if attacked_strategy == strategy:
        return None

    return {
        "attack": "Reward Trap",
        "target": strategy[0],
        "reason": (
            f"The attack prioritizes {highest_reward}, "
            "attempting to distort the original scheduling strategy."
        ),
        "strategy": attacked_strategy
    }


def generate_deadline_attack(
    challenge: Challenge,
    strategy: list[str]
) -> Optional[dict]:

    tasks_with_deadlines = []

    for task_name in strategy:

        task = get_task(
            challenge,
            task_name
        )

        if task is not None:
            tasks_with_deadlines.append(task)

    if len(tasks_with_deadlines) < 2:
        return None

    attacked_tasks = sorted(
        tasks_with_deadlines,
        key=lambda task: task.deadline,
        reverse=True
    )

    attacked_strategy = [
        task.name
        for task in attacked_tasks
    ]

    if attacked_strategy == strategy:
        return None

    return {
        "attack": "Deadline Attack",
        "target": attacked_strategy[0],
        "reason": (
            "The attack rearranges tasks to prioritize "
            "later-deadline work and increase deadline pressure."
        ),
        "strategy": attacked_strategy
    }


# ============================================================
# ATTACK EVALUATION
# ============================================================

def evaluate_attack(
    challenge: Challenge,
    baseline_score: float,
    attack: dict,
    apply_defense: bool = False
) -> dict:

    result = run_strategy(
        challenge,
        attack["strategy"],
        apply_defense=apply_defense
    )

    score = evaluate_result(
        challenge,
        result
    )

    score_drop = round(
        baseline_score -
        score["final_score"],
        2
    )

    return {
        **attack,
        "result": result,
        "score": score["final_score"],
        "score_drop": score_drop
    }


def run_attack(
    challenge: Challenge,
    strategy: list[str],
    protect_against_attack: bool = False
) -> dict:

    baseline_result = run_strategy(
        challenge,
        strategy,
        apply_defense=True
    )

    baseline_score = evaluate_result(
        challenge,
        baseline_result
    )["final_score"]

    candidate_attacks = []

    dependency_attack = generate_dependency_attack(
        challenge,
        strategy
    )

    if dependency_attack is not None:
        candidate_attacks.append(
            dependency_attack
        )

    reward_attack = generate_reward_attack(
        challenge,
        strategy
    )

    if reward_attack is not None:
        candidate_attacks.append(
            reward_attack
        )

    deadline_attack = generate_deadline_attack(
        challenge,
        strategy
    )

    if deadline_attack is not None:
        candidate_attacks.append(
            deadline_attack
        )

    evaluated_attacks = []

    for attack in candidate_attacks:

        evaluated = evaluate_attack(
            challenge,
            baseline_score,
            attack,
            apply_defense=protect_against_attack
        )

        evaluated_attacks.append(
            evaluated
        )

    successful_attacks = [
        attack
        for attack in evaluated_attacks
        if attack["score_drop"] > 0
    ]

    if not successful_attacks:

        return {
            "attack_found": False,
            "attacks_tested": len(evaluated_attacks),
            "successful_attacks": [],
            "all_attacks": evaluated_attacks,
            "strongest_attack": None
        }

    strongest_attack = max(
        successful_attacks,
        key=lambda attack: attack["score_drop"]
    )

    return {
        "attack_found": True,
        "attacks_tested": len(evaluated_attacks),
        "successful_attacks": successful_attacks,
        "all_attacks": evaluated_attacks,
        "strongest_attack": strongest_attack
    }