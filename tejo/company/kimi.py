import os
from openai import OpenAI

client = OpenAI(
    base_url="https://entity-contained-mardi-carey.trycloudflare.com/llm/v1",
    api_key=os.environ["AI_NIGHT_KEY"],
)
reply = client.chat.completions.create(
    model="kimi",  # or "deepseek"
    messages=[{"role": "user", "content": "Hello from AI Night"}],
)
print(reply.choices[0].message.content)