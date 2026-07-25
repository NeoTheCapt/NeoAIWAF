"use client";

import ReactMarkdown from "react-markdown";

export function Markdown({ content }: { content: string }) {
  return (
    <div className="md-body">
      <ReactMarkdown>{content}</ReactMarkdown>
    </div>
  );
}
