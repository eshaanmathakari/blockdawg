import {
  ArrowRight,
  ArrowUpRight,
  Braces,
  Check,
  FileCheck2,
  Fingerprint,
  GitFork,
  LockKeyhole,
  Play,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import "./showcase.css";

function Flow() {
  const routes = [
    "M82 154 C160 154 128 55 229 55",
    "M82 154 H229",
    "M82 154 C160 154 128 253 229 253",
    "M229 55 C308 55 304 100 385 100",
    "M229 154 C305 154 302 100 385 100",
    "M229 154 C305 154 302 209 385 209",
    "M229 253 C310 253 304 209 385 209",
    "M385 100 C457 100 459 49 531 49",
    "M385 100 C457 100 459 154 531 154",
    "M385 209 C457 209 459 154 531 154",
    "M385 209 C457 209 459 259 531 259",
  ];
  return (
    <svg
      viewBox="0 0 610 330"
      className="flow"
      role="img"
      aria-label="Schematic example of a seed transfer splitting and regrouping across wallets, with three possible outcomes"
    >
      <defs>
        <pattern id="dots" width="14" height="14" patternUnits="userSpaceOnUse">
          <circle cx="2" cy="2" r="1.15" fill="#ced8f2" />
        </pattern>
        <linearGradient id="ink" gradientUnits="userSpaceOnUse" x1="82" x2="531">
          <stop stopColor="#3154ed" />
          <stop offset="1" stopColor="#6287ff" />
        </linearGradient>
      </defs>
      <rect width="610" height="330" fill="url(#dots)" />
      {[0, 1].map((layer) => (
        <g key={layer} fill="none" strokeLinecap="round">
          {routes.map((d, i) => (
            <path
              key={d}
              d={d}
              stroke={i === 10 ? "#8594b7" : i === 7 ? "#059a82" : "url(#ink)"}
              strokeWidth={layer ? 2 : 10}
              strokeOpacity={layer ? 1 : 0.1}
              strokeDasharray={i === 10 ? "5 6" : undefined}
            />
          ))}
        </g>
      ))}
      {[
        [154, 154],
        [307, 128],
        [458, 74],
        [309, 231],
        [459, 181],
        [153, 104],
      ].map(([x, y]) => (
        <circle
          key={x}
          cx={x}
          cy={y}
          r="4.5"
          fill={y === 74 ? "#059a82" : "#335df6"}
          stroke="white"
          strokeWidth="1.5"
        />
      ))}
      {[
        [229, 55],
        [229, 154],
        [229, 253],
        [385, 100],
        [385, 209],
      ].map(([x, y], i) => (
        <g key={i} transform={`translate(${x} ${y})`}>
          <circle r="23" fill="white" stroke="#b8c7ff" strokeWidth="1.5" />
          <circle
            r="15"
            fill={i === 1 || i === 3 ? "#355dec" : "#e6ecff"}
            stroke="#3154ed"
            strokeWidth="1.5"
          />
          <circle r="5" fill={i === 1 || i === 3 ? "white" : "#3154ed"} />
        </g>
      ))}
      <g transform="translate(82 154)">
        <circle r="58" fill="#3154ed" opacity=".06" />
        <circle r="48" fill="white" stroke="#c4ceff" />
        <circle r="39" fill="#264bd9" />
        <path d="M0 -26 -15 0 0 8 15 0Z M0 12 -15 4 0 25 15 4Z" fill="#fff" />
        <path d="M0 -26V8L15 0Z M0 12V25L15 4Z" fill="#aabfff" />
      </g>
      {[49, 154, 259].map((y, i) => (
        <g transform={`translate(531 ${y})`} key={y}>
          <rect
            x="-26"
            y="-26"
            width="52"
            height="52"
            rx="15"
            fill={["#027968", "#244be0", "#ffffff"][i]}
            stroke={["#027968", "#244be0", "#8d9cbc"][i]}
          />
          {i === 0 ? (
            <Check x="-14" y="-14" width="28" height="28" color="#fff" />
          ) : i === 1 ? (
            <GitFork x="-13" y="-13" width="26" height="26" color="#fff" />
          ) : (
            <text y="8" textAnchor="middle" fontSize="24" fill="#7181a0">
              ?
            </text>
          )}
        </g>
      ))}
      <g fill="#415477" fontFamily="monospace" fontSize="13" textAnchor="middle">
        <text x="82" y="233">
          SEED
        </text>
        <text x="531" y="96">
          LABELLED
        </text>
        <text x="531" y="201">
          ONWARD
        </text>
        <text x="531" y="306">
          UNRESOLVED
        </text>
      </g>
    </svg>
  );
}

const cases = [
  ["Ronin", "2022", "Full", "95.98", "96.12", "8 / 8", "OFAC cluster"],
  ["Euler", "2023", "Recovery", "99.79", "99.79", "6 / 7", "Reference cluster"],
  ["Bybit", "2025", "10 days", "5.45", "4.08", "—", "4,174 address-budget stops"],
  ["Binance", "Oct 2026", "48 hours", "0.00", "0.00", "—", "EVM only · out_of_coverage_chain"],
];
function Coverage({ value }: { value: string }) {
  return (
    <div className="cell">
      <b>{value}%</b>
      <div>
        <span style={{ width: value + "%" }} />
      </div>
    </div>
  );
}
export default function Home() {
  return (
    <main className="show">
      <header>
        <div className="wrap">
          <span className="word">
            <Fingerprint size={30} strokeWidth={2.2} />
            BlockDawg
          </span>
          <nav>
            <a href="#arena">Replay Arena</a>
            <a href="#local">Run locally</a>
            <a href="/evidence" className="entry">
              Evidence viewer <ArrowUpRight size={17} />
            </a>
          </nav>
        </div>
      </header>
      <div className="wrap">
        <section className="hero">
          <div>
            <div className="eyebrow">
              <span /> Open-source blockchain forensics
            </div>
            <h1>
              Trace the flow.
              <br />
              <em>Check the math.</em>
            </h1>
            <p>
              Follow funds after a crypto theft. Compare two ways to account for each transfer and see
              exactly where the evidence runs out.
            </p>
            <div className="actions">
              <a className="primary" href="/evidence?demo=1">
                <Play size={16} fill="currentColor" />
                Explore demo
              </a>
              <a href="/evidence">
                Open evidence <ArrowRight size={17} />
              </a>
            </div>
            <small>
              <LockKeyhole size={14} /> Local files only · No wallet or API keys
            </small>
          </div>
          <figure>
            <Flow />
            <figcaption>SYNTHETIC DEMO · ILLUSTRATIVE FLOW</figcaption>
          </figure>
        </section>
        <section id="arena">
          <div className="sectionTitle">
            <h2>Replay Arena</h2>
            <span>
              <ShieldCheck size={15} /> Keyless historical snapshot
            </span>
          </div>
          <p>
            Share of selected principal allocated to labelled destinations under each accounting method.
          </p>
          <div className="board">
            <div className="record legends">
              <div>Incident</div>
              <div>Window</div>
              <div>
                <i />
                FIFO
              </div>
              <div>
                <i />
                Haircut
              </div>
              <div>Cluster recall</div>
              <div>Scope</div>
            </div>
            {cases.map(([name, year, window, fifo, hair, recall, scope], i) => (
              <article key={name} className={"record row" + i}>
                <div>
                  <span className="monogram">{name[0]}</span>
                  <strong>{name}</strong> <small>{year}</small>
                </div>
                <div>{window}</div>
                <div>
                  <label>FIFO</label>
                  <Coverage value={fifo} />
                </div>
                <div>
                  <label>Haircut</label>
                  <Coverage value={hair} />
                </div>
                <div>
                  <label>Cluster recall</label>
                  {recall}
                </div>
                <div>{scope}</div>
              </article>
            ))}
          </div>
          <p className="caption">
            Project-reported results from earlier keyless runs. This page does not reverify them. A dash
            means recall was not supplied. Zero EVM coverage leaves other chains unresolved.
          </p>
        </section>
        <section className="principles">
          <article>
            <GitFork />
            <h3>Two allocation rules</h3>
            <p>
              FIFO spends earlier credits first. Haircut allocates each payment proportionally. Neither
              proves legal ownership or identifies particular coins.
            </p>
          </article>
          <article>
            <Braces />
            <h3>Reproducible amounts</h3>
            <p>
              Integer units and exact fractions keep every allocation auditable. The viewer checks that
              labelled amounts and gaps add up to the selected principal.
            </p>
          </article>
          <article>
            <FileCheck2 />
            <h3>Evidence you can inspect</h3>
            <p>
              Our goal is to make every rule explicit and every terminal label traceable to a dated
              source. Source quality still needs human review.
            </p>
          </article>
        </section>
        <section id="local">
          <h2>Run locally</h2>
          <p>
            From the repository root, use Python 3.12 and a pinned historical ETH slice at the path
            below.
          </p>
          <pre>
            <code>{`python3 -B -S -m tracer.protocol_labels --out /tmp/arena-labels.json
python3 -B -S -m tracer.dual_accounting \\
  --slice /tmp/slice.json.gz --labels /tmp/arena-labels.json \\
  --asset ETH --haircut-mode scaled --out /tmp/dual.json`}</code>
          </pre>
          <a href="/evidence">
            <Terminal size={17} />
            Open the report or a scorecard <ArrowRight size={17} />
          </a>
        </section>
        <footer>BlockDawg · Historical fund-flow analysis</footer>
      </div>
    </main>
  );
}
