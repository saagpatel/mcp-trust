# Correctness questions

These files hold questions with provable answers for servers that have a trust card here
and compute things, such as dates, units, contrast, hashes, arithmetic, colour vision and
regular expressions. They are for one purpose: to find out whether a server's answers are right. The safety grade does not use them.

None of the eleven servers is in the public catalog yet, so no result can be shown there.
Adding them is a separate decision.

No results are stored here. The questions say nothing about whether a server
answers them well.

## How a question is made

- The package version is the one on the server's trust card.
- Each question names the documented rule of the server that it rests on.
  After "Form:" it says how the reply must look. Field names and forms come from the
  published code. A reply in any other form is no answer, never a wrong one.
- Two sources give the expected answer. Each is a separate computation, or a
  published value. For a quantity that exists only by definition, such as the imperial
  gallon, they are two publications of that definition. `python -m scripts.correctness.check` recomputes both for every
  question and fails when either one differs from the stored answer.
- Text, dates, hashes, colours and yes-or-no answers must match exactly.
- A number gets the precision that the server documents, and `tolerance.source` says
  where: 1e-9 of its size for exact factors and 64-bit arithmetic, 0.0051 for contrast
  ratios shown with two decimals, 0.05 for colour distances shown with one, 0.005 where
  the examples show two. Where no precision is documented and the factors differ, the
  question is thrown out.
- A simulated colour is asked only where rounding and cutting off give the same result.
- A reply that was cut off is no answer. One thing cannot be seen: a list of matches
  that ends early at the end of a line, or inside the last group or position, still has
  the known form.
- Where a server's documentation leaves room for another fair answer, the question
  is in the file with `thrown_out` and the reason. It never counts.

The tool names, arguments and reply formats were read from the published packages.
No server was started to write the questions.

`published_vectors.json` holds hash values as printed in the named documents.

The format is `correctness-questions/1`, the input of the correctness exam example
in [mcp-kit](https://github.com/saagpatel/mcp-kit).

## Running the exam

`python scripts/run_correctness_exam.py PATH_TO_MCP_KIT NEW_FOLDER` builds one image per
server and runs every questions file twice, always in containers without a network. It
needs a running Docker. It first shows with a homemade server that the container is
closed, and stops when it cannot. `images/` holds the pinned versions and hashes. Building
runs no code of the examined packages. `images/start.json` names the libraries that
the answers depend on, such as mathjs or culori, with their pinned versions. The math
server is installed with its `scientific` extra, which its matrix tools need.

The script needs mcp-kit without local changes and writes its commit to `about.json`. An
mcp-kit that does not record how each reply was read is too old and is refused: version
0.3.0 (not released yet) or later is needed. Stopping the script with Ctrl-C lets the runner remove its
container first. A third Ctrl-C kills a runner that does not react. The script then prints
a command that lists containers of the examined image, because one can be left. After a
stop during the first check, it prints the name of the container that can be left.

It needs 30 GB of free disk before every build, and the exam takes about 3 to 5 GB on top.

The images and Docker's build cache stay after the exam. The 3 to 5 GB are an
estimate; nobody has measured them yet. The image ids are in the `*.id` files of the results
folder. Remove them with `docker image rm ID`. `docker builder prune` clears the build
cache, also that of other projects.
