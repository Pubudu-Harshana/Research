import sys
import logging
from app.agent.agent import StatefulAgent
from app.config import config

# Setup logging to be file-only by default to keep CLI output clean
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(config.LOGS_DIR / "agent_debug.log", encoding="utf-8")
    ]
)

def check_ollama_status(agent: StatefulAgent) -> bool:
    """Verifies that the local Ollama instance is active and has the required model."""
    print("Initializing Agent. Checking local Ollama connection...")
    try:
        # Send a quick connection test ping
        response = agent.llm_client.chat(
            messages=[{"role": "user", "content": "ping"}],
            temperature=0.0
        )
        print(f"Ollama connection successful. Using model: '{agent.llm_client.model}'")
        return True
    except Exception as e:
        print("\n" + "="*60)
        print(" OLLAMA RUNTIME ERROR")
        print("="*60)
        print(f"Failed to connect to local Ollama server at: {config.OLLAMA_BASE_URL}")
        print(f"Details: {e}")
        print("\nTo resolve this:")
        print("1. Ensure Ollama application is running on your machine.")
        print(f"2. Pull the model using command: 'ollama pull {config.LLM_MODEL}'")
        print("="*60 + "\n")
        return False

def main():
    print("="*60)
    print(" Stateful AI Coding Agent - Terminal Interface ")
    print("="*60)

    try:
        agent = StatefulAgent()
    except Exception as e:
        print(f"Initialization failed: {e}")
        sys.exit(1)

    if not check_ollama_status(agent):
        sys.exit(1)

    print("\nType your task and press Enter. Type 'exit' to quit.")
    print("="*60 + "\n")

    while True:
        try:
            user_input = input("You: ").strip()
            if not user_input:
                continue
            if user_input.lower() in ["exit", "quit", "/exit"]:
                print("Goodbye!")
                break

            print("\nAgent:")
            result = agent.run(user_input)

            # Print final run summary
            print("\n" + "-"*40)
            print(f"Run Summary:")
            print(f"  Status:          {result['status']}")
            print(f"  Files Generated: {', '.join(result['generated_files']) if result['generated_files'] else 'None'}")
            print(f"  Errors:          {len(result['errors'])} encountered")
            cov = result['coverage']
            print(f"  State Coverage:  {cov['visited_states_count']}/{cov['total_states_count']} ({cov['coverage_percentage']}%)")
            print("-"*40 + "\n")

        except KeyboardInterrupt:
            print("\nSession interrupted. Goodbye!")
            break
        except Exception as e:
            print(f"\nAn error occurred during execution: {e}\n")

if __name__ == "__main__":
    main()
