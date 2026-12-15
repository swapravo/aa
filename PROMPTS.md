# Prompt log

Every prompt passed to Claude in this project, in order. API keys are redacted. Prompts 1-8 were backfilled by hand; later ones are appended automatically by `log_prompt.py` (a `UserPromptSubmit` hook in `.claude/settings.json`).

### Prompt 1

> lets build an llm.py file that makes a call to an llm via openrouter. i'll supply an openrouter key
> 
> add response parsing
> timeout errors
> exponential backoff

### Prompt 2

> [OpenRouter API key]
> also recover
> rate limits
> intermittent network connectivity
> 
> use this key and run and show how our code recovers from these errors

### Prompt 3

> use this key insteasd

### Prompt 4

> build me a script so that i can run it and see it end in erorrs and recover from them live

### Prompt 5

> lets also save the openrouter keys into .env

### Prompt 6

> okay, so lets build an input contract and an output contract so that we can detect bugs :
> 
> 
> >> input will be a function  and line numbers for them in a json block -- so form the json accordingly
> >> the kind of security vulnerability detected and the line numbers  -- in json again
> 
> store these as dataclasses in schemas.py

### Prompt 7

> lets build a toolset for this:
> 
> 1. read of files
> 2. writing / editing of files
> 3. searching / find ing of pieces of text
> 4. run_command for the running of tools
> 
> 
> 
> do not build tool descriptions / invokers just yet

### Prompt 8

> push these to https://github.com/swapravo/aa and also log every prompt that i pass
