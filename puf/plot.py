import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from analyze import WIDTH, load_all, majority


def main(out):
    sessions, _ = load_all()
    flips = []
    for reads in sessions:
        ref = majority(reads)
        flips.append([sum(r[i] != ref[i] for r in reads) / len(reads) for i in range(WIDTH)])
    peak = [max(f[i] for f in flips) for i in range(WIDTH)]
    unstable = [i for i in range(WIDTH) if peak[i] > 0]
    total = sum(len(s) for s in sessions)

    plt.rcParams.update({"font.size": 9, "font.family": "serif", "axes.grid": True,
                         "grid.alpha": 0.3, "grid.linewidth": 0.5})
    fig, (top, bottom) = plt.subplots(2, 1, figsize=(6.6, 4.4),
                                      gridspec_kw={"height_ratios": [1, 1.25]})
    top.bar(range(WIDTH), peak, color="#0072B2", width=0.9)
    top.set_xlim(-1, WIDTH)
    top.set_ylim(0, 0.55)
    top.set_ylabel("peak flip rate")
    top.set_xlabel("response bit index")
    top.set_title(f"{WIDTH - len(unstable)} of {WIDTH} bits never flipped in {total} "
                  f"valid reads across {len(sessions)} sessions", fontsize=8.5)
    for i in unstable:
        top.annotate(str(i), (i, peak[i]), textcoords="offset points",
                     xytext=(0, 2), ha="center", fontsize=6)
        bottom.plot(range(len(sessions)), [f[i] for f in flips], marker="o",
                    markersize=3.5, linewidth=1.2, label=f"bit {i}")
    bottom.set_xticks(range(len(sessions)))
    bottom.set_xticklabels([f"session {n + 1}" for n in range(len(sessions))])
    bottom.set_ylabel("flip rate within session")
    bottom.legend(fontsize=6.5, ncol=4, loc="upper right")
    fig.tight_layout()
    fig.savefig(out, bbox_inches="tight", dpi=200)
    print("wrote", out)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "puf_stability.pdf")
