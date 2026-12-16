import { useEffect, useRef, useState } from "react";
import { Sparkles, X } from "lucide-react";

const STORAGE_KEY = "arena.ai.float.position.v1";
const SIZE = 76;
const MARGIN = 12;

function clampPosition(point) {
  const maxX = Math.max(MARGIN, window.innerWidth - SIZE - MARGIN);
  const maxY = Math.max(MARGIN, window.innerHeight - SIZE - MARGIN);
  return { x: Math.min(maxX, Math.max(MARGIN, point.x)), y: Math.min(maxY, Math.max(MARGIN, point.y)) };
}

function readPosition() {
  try {
    const saved = JSON.parse(localStorage.getItem(STORAGE_KEY) || "null");
    if (Number.isFinite(saved?.x) && Number.isFinite(saved?.y)) return saved;
  } catch { /* Use the safe default when storage is unavailable. */ }
  return { x: Math.max(MARGIN, window.innerWidth - SIZE - 28), y: Math.max(MARGIN, window.innerHeight - SIZE - 34) };
}

export default function ArenaAIFloat({ onOpen }) {
  const [position, setPosition] = useState(readPosition);
  const [mood, setMood] = useState("happy");
  const [dragging, setDragging] = useState(false);
  const drag = useRef(null);
  const suppressClick = useRef(false);
  const moved = useRef(false);

  useEffect(() => {
    const handleResize = () => setPosition(current => clampPosition(current));
    window.addEventListener("resize", handleResize);
    return () => window.removeEventListener("resize", handleResize);
  }, []);

  const handlePointerDown = event => {
    if (event.button !== 0 && event.pointerType !== "touch") return;
    const rect = event.currentTarget.getBoundingClientRect();
    drag.current = { pointerId: event.pointerId, offsetX: event.clientX - rect.left, offsetY: event.clientY - rect.top, startX: event.clientX, startY: event.clientY };
    moved.current = false;
    suppressClick.current = false;
    event.currentTarget.setPointerCapture?.(event.pointerId);
    setMood("curious");
  };

  const handlePointerMove = event => {
    if (!drag.current || drag.current.pointerId !== event.pointerId) return;
    const dx = event.clientX - drag.current.startX;
    const dy = event.clientY - drag.current.startY;
    if (Math.abs(dx) + Math.abs(dy) > 7) {
      moved.current = true;
      setDragging(true);
      setMood("excited");
    }
    if (moved.current) setPosition(clampPosition({ x: event.clientX - drag.current.offsetX, y: event.clientY - drag.current.offsetY }));
  };

  const finishDrag = event => {
    if (!drag.current || drag.current.pointerId !== event.pointerId) return;
    if (moved.current) {
      suppressClick.current = true;
      try { localStorage.setItem(STORAGE_KEY, JSON.stringify(clampPosition(position))); } catch { /* Position remains movable for this session. */ }
    }
    drag.current = null;
    setDragging(false);
    setMood("happy");
  };

  const handleClick = () => {
    if (suppressClick.current) { suppressClick.current = false; return; }
    onOpen?.();
  };

  return <div className={`arena-ai-float ${dragging ? "is-dragging" : ""}`} style={{ left: position.x, top: position.y }}>
    <button type="button" className={`arena-ai-orb mood-${mood}`} onPointerDown={handlePointerDown} onPointerMove={handlePointerMove} onPointerUp={finishDrag} onPointerCancel={finishDrag} onClick={handleClick} onPointerEnter={() => !dragging && setMood("curious")} onPointerLeave={() => !dragging && setMood("happy")} aria-label="Open ARENA AI Copilot. Drag to move." title="ARENA AI · Drag to move · Click to chat">
      <span className="arena-ai-orb-halo"/><span className="arena-ai-face" aria-hidden="true"><i className="arena-ai-brow left"/><i className="arena-ai-brow right"/><i className="arena-ai-eye left"/><i className="arena-ai-eye right"/><i className="arena-ai-cheek left"/><i className="arena-ai-cheek right"/><i className="arena-ai-mouth"/></span><span className="arena-ai-orb-spark"><Sparkles size={12}/></span>
    </button>
    <span className="arena-ai-float-label">ARENA AI</span>
  </div>;
}
