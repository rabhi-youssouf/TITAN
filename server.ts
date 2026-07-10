import express from "express";
import path from "path";
import { createServer as createViteServer } from "vite";
import { GoogleGenAI } from "@google/genai";
import dotenv from "dotenv";

dotenv.config();

const ai = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY,
  httpOptions: {
    headers: {
      'User-Agent': 'aistudio-build',
    }
  }
});

async function startServer() {
  const app = express();
  app.use(express.json());
  const PORT = 3000;

  // API Route: Analyze Threat / Process Tree / Hash
  app.post("/api/analyze-threat", async (req, res) => {
    try {
      const { query, type } = req.body;
      let prompt = "";
      if (type === "hash") {
        prompt = `You are an expert EDR threat analyst. Provide a brief security analysis for this SHA-256 hash or hash query: "${query}".
Suggest whether it might correspond to known benign software or potential threats, and outline the recommended triage/remediation steps for a security operations center (SOC). Keep your response structured, concise, and professional.`;
      } else if (type === "behavior") {
        prompt = `You are an expert EDR threat analyst. Analyze this behavioral log/activity snapshot:
"${query}"
Detail if this resembles ransomware (e.g., rapid file modifications), process injection, or unauthorized system changes, and how a custom EDR ruleset can detect and mitigate this on Windows. Suggest a specific detection rule or heuristic. Keep your response highly technical yet concise.`;
      } else {
        prompt = `You are a senior Windows systems programmer and security researcher. Help with the following Windows EDR query:
"${query}"
Provide a clear, technically precise explanation using Windows APIs (such as ReadDirectoryChangesW, CreateToolhelp32Snapshot, OpenProcess, TerminateProcess, Minifilters). Keep it direct and professional.`;
      }

      const response = await ai.models.generateContent({
        model: "gemini-3.5-flash",
        contents: prompt,
      });

      res.json({ analysis: response.text });
    } catch (error: any) {
      console.error("Gemini API Error:", error);
      res.status(500).json({ error: error.message || "Failed to analyze threat." });
    }
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = __dirname;
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on port ${PORT}`);
  });
}

startServer();
