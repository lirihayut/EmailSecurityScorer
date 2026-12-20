import { evaluateEmailRisk } from '../analysis/scoringEngine.js';
import { getUrlReputation } from '../analysis/virusTotalService.js';
import { analyzeWithAiModel, combineScores } from '../analysis/aiModelService.js';

// Using Set for O(1) lookup performance
const blacklist = new Set(['malicious@attacker.com']);

export const analyzeEmail = async (req, res) => {
  try {
    const { sender, subject, body, links, headers } = req.body;

    // Parallel execution for all links
    const externalResults = links?.length
      ? await Promise.all(links.map(getUrlReputation))
      : [];

    const ruleResult = evaluateEmailRisk(
      { sender, body, links, headers, externalResults },
      blacklist
    );

    // AI model layer runs alongside the deterministic rules; if it is not
    // configured or fails, the verdict falls back to rules only.
    const aiResult = await analyzeWithAiModel({ sender, subject, body, links });
    const analysis = combineScores(ruleResult, aiResult);

    res.json({ 
      status: 'success', 
      data: analysis,
      meta: {
        scanned_links: externalResults.length,
        ai_model: analysis.ai?.model || null
      }
    });
  } catch (error) {
    console.error('Analysis failed:', error);
    res.status(500).json({ status: 'error', message: 'Internal Server Error' });
  }
};

export const addToBlacklist = (req, res) => {
  const { email } = req.body;
  
  if (email) {
    blacklist.add(email); 
  }
  
  res.status(201).json({ 
    status: 'success', 
    message: 'Added to blacklist', 
    current_list: [...blacklist] 
  });
};

export const removeFromBlacklist = (req, res) => {
  const emailToRemove = req.params.email;
  
  // Set.delete returns true if item existed, false otherwise
  const existed = blacklist.delete(emailToRemove); 
  
  res.json({ 
    status: 'success', 
    message: existed ? 'Removed from blacklist' : 'Email not found in blacklist',
    current_list: [...blacklist]
  });
};

export const getBlacklist = (req, res) => {
    res.json([...blacklist]);
};
