# Test on real files (v2.8)

This page says exactly what was tested, what the results are and what they do not show.

## What was used

**NapierOne**, a research data set from Edinburgh Napier University (<https://registry.opendata.aws/napierone/>, paper <https://arxiv.org/abs/2201.08154>):

- 5,100 normal files of 51 kinds (documents, photos, music, video, archives, password-protected files, programs).
- 3,100 files that **real ransomware had encrypted**: 100 files from each of 30 families, plus a second set for one of them (BlackMatter). The researchers ran the ransomware on their own isolated computer. The files are damaged documents, not programs.

**No live ransomware was downloaded, built or run for this project.** The results are about recognising files that real ransomware left behind. They are not a test against a running attack.

We also made 1,821 partly scrambled files ourselves: real NapierOne files in which some blocks were replaced by random data while the name and the first 4 KB stayed the same.

## How it was kept fair

The split was fixed before any tuning.

| | For building and training | Only for the test |
|---|---|---|
| Normal files | 2,550 | 2,550 |
| Ransomware families | 15 (1,500 files) | 15 other families (1,500 files) |
| Partly scrambled files | 913 | 908 |

Training families: BlackCat, Clop, Cuba, GandCrab, HelloKitty, Jigsaw, LockBit, Lorenz, Maze, MedusaLocker, NetWalker, Phobos, Sodinokibi, TeslaCrypt, WastedLocker.
Test families: AvosLocker, BadRabbit, BlackBasta, BlackMatter, Cerber, Chimera, Conti, CryptoLocker, DarkSide, Dharma, NotPetya, RansomEXX, Ryuk, SunCrypt, WannaCry.

One point to know: a first run raised false alarms on 20 test and 15 training files, all of them `.dll` files. The training half showed why: Windows stores its updates as compressed `PA30` files under a `.dll` name. The scanner now recognises that format. Because the false alarms in the test half had been seen by then, the zero below is a little optimistic.

## Results on the test files

| Final risk score | v2.7.1 | v2.8 |
|---|---|---|
| Real encrypted files, unseen families: noticed (25 or more) | 91.8% | 98.8% |
| Real encrypted files, unseen families: held or quarantined (50 or more) | 56.0% | 98.1% |
| Real encrypted files, unseen families: quarantined (75 or more) | 20.0% | 89.2% |
| Partly scrambled files: held (50 or more) | 0% | 78.2% |
| Normal files wrongly held (50 or more) | 5.1% | 0 of 2,550 |

The machine-learning model alone, on 4,958 test files including the partly scrambled ones: accuracy 96.1%, precision 99.95%, recall 92.0%. The rules alone: 94.3%, 100% and 88.3%.

## Reaction to a pretend attack

A harmless script overwrote copies of files in one test folder. The computer ran Linux. The numbers on a Windows laptop will differ.

| Pretend attack | v2.7.1 | v2.8.2 |
|---|---|---|
| 400 files, 50 ms between files, renamed | all 400 scrambled | 12, 29 and 29 scrambled in three runs; program paused after 0.6 to 1.5 s |
| The same while another program writes about 10 MB per second | not measured | 44 and 45 scrambled in two runs; the right program paused after about 2.3 s (v2.8.1) |
| 1,000 files, 10 ms between files, name kept | not measured | 52 to 57 scrambled in three runs; program paused after 0.6 to 0.7 s |
| 1,500 files at full speed (1.0 s in total) | not measured | all scrambled before the reaction; the backups are the answer here |
| 320 normal files copied quickly | not measured | nothing flagged, nothing paused |

Version 2.8.0 reacted a little earlier (7 to 14 files), but on a real Windows PC it paused Firefox by mistake while Windows Explorer unpacked a zip of sample files. Version 2.8.1 asks for more evidence before it pauses a program, which costs a few files. Pausing an attacking script has not been tested on Windows.

On that Windows laptop, the app's own safe simulation (20 small scrambled files and a ransom note, written within 2 s while the start-up scan was running) was handled about 4 to 5 s after it began with version 2.8.2. In version 2.8.1, a run with 10 files took about 22 s, and finding the program behind the files took 3 to 7 s of that. These are single runs. No innocent program was paused in either.

## What is still not solved

- A file has to be touched before the platform can notice it. Windows' own "Controlled folder access" can block a program earlier.
- An attack that finishes in about a second is over before it can be stopped. Recovery then depends on the backups.
- About 1 in 5 partly scrambled files was missed. Videos and bitmap pictures contain no checksums, so they can only be judged when a clean backup copy exists for comparison.
- In the second BlackMatter set the files have random names and no known type. 99% were noticed, but only 2% scored high enough to be held.
- The program behind an attack is sometimes unknown. A guess is labelled as a guess, and guessed programs are never paused or stopped.
- A running ransomware program can behave differently from the files it leaves behind. Testing that needs an isolated laboratory and supervision.

## Data credit

NapierOne data set: Simon R. Davies, Richard Macfarlane and William J. Buchanan, Edinburgh Napier University. The data set itself is not part of this project. The model file contains only numbers measured from it.
