import json
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

SCHEMES = [("pact", "PACT", "C0", "o", "-"),
           ("pact_rejoin", "PACT rejoin", "C0", "s", "--"),
           ("kemtls_pdk768", "KEMTLS-PDK, server auth.", "C1", "^", "-"),
           ("kemtls_pdk768_mutual", "KEMTLS-PDK, mutual", "C1", "^", "--"),
           ("pqtls_mutual", "PQ-TLS 1.3 mutual", "C3", "v", "-"),
           ("slap_iod", "SLAP-IoD (symmetric)", "C2", "D", "-")]
LOSS = [0, 1, 2, 5, 10]


def main(src, out):
    with open(src) as f:
        data = json.load(f)
    plt.rcParams.update({"font.size": 7})
    fig, axes = plt.subplots(1, 2, figsize=(3.5, 2.7))
    for ax, (profile, title) in zip(axes, [("geo541", "GEO, 541 ms"), ("leo45", "LEO, 45 ms")]):
        for key, name, colour, marker, style in SCHEMES:
            ax.plot(LOSS, [data[f"{profile}|{l}|{key}"]["mean"] / 1000 for l in LOSS],
                    style, color=colour, marker=marker, ms=3, lw=1, label=name)
        ax.set_yscale("log")
        ax.set_title(title, fontsize=7)
        ax.set_xlabel("Packet loss (%)")
        ax.set_xticks(LOSS)
        ax.grid(alpha=.3, which="both", lw=.4)
    axes[0].set_ylabel("Mean completion (s)")
    handles, labels = axes[0].get_legend_handles_labels()
    fig.tight_layout(rect=(0, .2, 1, 1))
    fig.legend(handles, labels, loc="lower center", ncol=2, fontsize=6, frameon=False)
    fig.savefig(out, bbox_inches="tight", dpi=200)
    print("wrote", out)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
