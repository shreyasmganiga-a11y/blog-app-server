// server.js
const express = require("express");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const cors = require("cors");
const mongoose = require("mongoose");

const app = express();
const PORT = process.env.PORT || 3001;
const JWT_SECRET =
  process.env.JWT_SECRET || "your-secret-key-change-in-production";
const MONGODB_URI =
  process.env.MONGODB_URI || "mongodb://127.0.0.1:27017/miniblog";

// Middleware
app.use(cors());
app.use(express.json());

// MongoDB Connection
mongoose
  .connect(MONGODB_URI)
  .then(() => console.log("MongoDB connected successfully"))
  .catch((err) => console.error("MongoDB connection error:", err));

// Mongoose Schemas
const userSchema = new mongoose.Schema({
  fullName: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  createdAt: { type: Date, default: Date.now },
});

const postSchema = new mongoose.Schema({
  title: { type: String, required: true },
  description: { type: String, required: true },
  authorId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: "User",
    required: true,
  },
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date },
});

const commentSchema = new mongoose.Schema({
  postId: { type: mongoose.Schema.Types.ObjectId, ref: "Post", required: true },
  authorId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: "User",
    required: true,
  },
  text: { type: String, required: true },
  createdAt: { type: Date, default: Date.now },
});

const reactionSchema = new mongoose.Schema({
  postId: { type: mongoose.Schema.Types.ObjectId, ref: "Post", required: true },
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  emoji: { type: String, required: true },
  createdAt: { type: Date, default: Date.now },
});

// Create indexes for better query performance
reactionSchema.index({ postId: 1, userId: 1, emoji: 1 });

// Models
const User = mongoose.model("User", userSchema);
const Post = mongoose.model("Post", postSchema);
const Comment = mongoose.model("Comment", commentSchema);
const Reaction = mongoose.model("Reaction", reactionSchema);

// Auth Middleware
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];

  if (!token) {
    return res.status(401).json({ error: "Access token required" });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ error: "Invalid or expired token" });
    }
    req.user = user;
    next();
  });
};

// AUTH ROUTES

// Register
app.post("/api/auth/register", async (req, res) => {
  try {
    const { fullName, email, password } = req.body;

    if (!fullName || !email || !password) {
      return res.status(400).json({ error: "All fields are required" });
    }

    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ error: "Email already exists" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const user = new User({
      fullName,
      email,
      password: hashedPassword,
    });

    await user.save();

    const token = jwt.sign({ id: user._id, email }, JWT_SECRET, {
      expiresIn: "7d",
    });

    res.status(201).json({
      token,
      user: { id: user._id, fullName: user.fullName, email: user.email },
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Server error" });
  }
});

// Login
app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: "Email and password required" });
    }

    const user = await User.findOne({ email });

    if (!user) {
      return res.status(401).json({ error: "Invalid credentials" });
    }

    const validPassword = await bcrypt.compare(password, user.password);

    if (!validPassword) {
      return res.status(401).json({ error: "Invalid credentials" });
    }

    const token = jwt.sign({ id: user._id, email: user.email }, JWT_SECRET, {
      expiresIn: "7d",
    });

    res.json({
      token,
      user: { id: user._id, fullName: user.fullName, email: user.email },
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Server error" });
  }
});

// Get current user
app.get("/api/auth/me", authenticateToken, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select("-password");
    if (!user) {
      return res.status(404).json({ error: "User not found" });
    }
    res.json({ id: user._id, fullName: user.fullName, email: user.email });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Server error" });
  }
});

// POST ROUTES

// Get all posts
app.get("/api/posts", async (req, res) => {
  try {
    const posts = await Post.find()
      .populate("authorId", "fullName email")
      .sort({ createdAt: -1 })
      .lean();

    const postsWithDetails = await Promise.all(
      posts.map(async (post) => {
        const comments = await Comment.find({ postId: post._id })
          .populate("authorId", "fullName email")
          .lean();

        const reactions = await Reaction.find({ postId: post._id }).lean();

        return {
          id: post._id,
          title: post.title,
          description: post.description,
          createdAt: post.createdAt,
          updatedAt: post.updatedAt,
          author: post.authorId
            ? {
                id: post.authorId._id,
                fullName: post.authorId.fullName,
                email: post.authorId.email,
              }
            : null,
          comments: comments.map((c) => ({
            id: c._id,
            postId: c.postId,
            text: c.text,
            createdAt: c.createdAt,
            author: c.authorId
              ? {
                  id: c.authorId._id,
                  fullName: c.authorId.fullName,
                  email: c.authorId.email,
                }
              : null,
          })),
          reactions: reactions.map((r) => ({
            id: r._id,
            postId: r.postId,
            userId: r.userId,
            emoji: r.emoji,
            createdAt: r.createdAt,
          })),
        };
      })
    );

    res.json(postsWithDetails);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Server error" });
  }
});

// Create post
app.post("/api/posts", authenticateToken, async (req, res) => {
  try {
    const { title, description } = req.body;

    if (!title || !description) {
      return res.status(400).json({ error: "Title and description required" });
    }

    const post = new Post({
      title,
      description,
      authorId: req.user.id,
    });

    await post.save();

    const author = await User.findById(req.user.id).select("-password");

    res.status(201).json({
      id: post._id,
      title: post.title,
      description: post.description,
      createdAt: post.createdAt,
      author: {
        id: author._id,
        fullName: author.fullName,
        email: author.email,
      },
      comments: [],
      reactions: [],
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Server error" });
  }
});

// Update post
app.put("/api/posts/:id", authenticateToken, async (req, res) => {
  try {
    const { id } = req.params;
    const { title, description } = req.body;

    const post = await Post.findById(id);

    if (!post) {
      return res.status(404).json({ error: "Post not found" });
    }

    if (post.authorId.toString() !== req.user.id) {
      return res
        .status(403)
        .json({ error: "Not authorized to edit this post" });
    }

    post.title = title;
    post.description = description;
    post.updatedAt = new Date();

    await post.save();

    const author = await User.findById(post.authorId).select("-password");
    const comments = await Comment.find({ postId: id })
      .populate("authorId", "fullName email")
      .lean();
    const reactions = await Reaction.find({ postId: id }).lean();

    res.json({
      id: post._id,
      title: post.title,
      description: post.description,
      createdAt: post.createdAt,
      updatedAt: post.updatedAt,
      author: {
        id: author._id,
        fullName: author.fullName,
        email: author.email,
      },
      comments: comments.map((c) => ({
        id: c._id,
        postId: c.postId,
        text: c.text,
        createdAt: c.createdAt,
        author: c.authorId
          ? {
              id: c.authorId._id,
              fullName: c.authorId.fullName,
              email: c.authorId.email,
            }
          : null,
      })),
      reactions: reactions.map((r) => ({
        id: r._id,
        postId: r.postId,
        userId: r.userId,
        emoji: r.emoji,
        createdAt: r.createdAt,
      })),
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Server error" });
  }
});

// Delete post
app.delete("/api/posts/:id", authenticateToken, async (req, res) => {
  try {
    const { id } = req.params;
    const post = await Post.findById(id);

    if (!post) {
      return res.status(404).json({ error: "Post not found" });
    }

    if (post.authorId.toString() !== req.user.id) {
      return res
        .status(403)
        .json({ error: "Not authorized to delete this post" });
    }

    // Delete associated comments and reactions
    await Comment.deleteMany({ postId: id });
    await Reaction.deleteMany({ postId: id });
    await Post.findByIdAndDelete(id);

    res.json({ message: "Post deleted successfully" });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Server error" });
  }
});

// COMMENT ROUTES

// Add comment
app.post("/api/posts/:postId/comments", authenticateToken, async (req, res) => {
  try {
    const { postId } = req.params;
    const { text } = req.body;

    if (!text) {
      return res.status(400).json({ error: "Comment text required" });
    }

    const post = await Post.findById(postId);
    if (!post) {
      return res.status(404).json({ error: "Post not found" });
    }

    const comment = new Comment({
      postId,
      authorId: req.user.id,
      text,
    });

    await comment.save();

    const author = await User.findById(req.user.id).select("-password");

    res.status(201).json({
      id: comment._id,
      postId: comment.postId,
      text: comment.text,
      createdAt: comment.createdAt,
      author: {
        id: author._id,
        fullName: author.fullName,
        email: author.email,
      },
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Server error" });
  }
});

// REACTION ROUTES

// Toggle reaction
app.post(
  "/api/posts/:postId/reactions",
  authenticateToken,
  async (req, res) => {
    try {
      const { postId } = req.params;
      const { emoji } = req.body;

      if (!emoji) {
        return res.status(400).json({ error: "Emoji required" });
      }

      const post = await Post.findById(postId);
      if (!post) {
        return res.status(404).json({ error: "Post not found" });
      }

      // Check if user already reacted with this emoji
      const existingReaction = await Reaction.findOne({
        postId,
        userId: req.user.id,
        emoji,
      });

      if (existingReaction) {
        // Remove reaction
        await Reaction.findByIdAndDelete(existingReaction._id);
        return res.json({ message: "Reaction removed", removed: true });
      }

      // Add reaction
      const reaction = new Reaction({
        postId,
        userId: req.user.id,
        emoji,
      });

      await reaction.save();

      res.status(201).json({
        id: reaction._id,
        postId: reaction.postId,
        userId: reaction.userId,
        emoji: reaction.emoji,
        createdAt: reaction.createdAt,
        removed: false,
      });
    } catch (error) {
      console.error(error);
      res.status(500).json({ error: "Server error" });
    }
  }
);

// SEED DATA
app.post("/api/seed", async (req, res) => {
  try {
    // Clear existing data
    await User.deleteMany({});
    await Post.deleteMany({});
    await Comment.deleteMany({});
    await Reaction.deleteMany({});

    // Create demo users
    const demoUsers = [
      {
        fullName: "Alice Johnson",
        email: "alice@demo.com",
        password: "demo123",
      },
      { fullName: "Bob Smith", email: "bob@demo.com", password: "demo123" },
      { fullName: "Carol Davis", email: "carol@demo.com", password: "demo123" },
    ];

    const createdUsers = [];
    for (const userData of demoUsers) {
      const hashedPassword = await bcrypt.hash(userData.password, 10);
      const user = new User({
        fullName: userData.fullName,
        email: userData.email,
        password: hashedPassword,
      });
      await user.save();
      createdUsers.push(user);
    }

    // Create demo posts
    const demoPosts = [
      {
        title: "Welcome to MiniBlog!",
        description:
          "This is a demo post. Feel free to add comments and reactions!",
      },
      {
        title: "Getting Started",
        description:
          'Create your own posts by clicking the "Create Post" button above.',
      },
      {
        title: "Community Guidelines",
        description: "Be respectful and kind to all members of our community.",
      },
    ];

    for (let i = 0; i < demoPosts.length; i++) {
      const post = new Post({
        ...demoPosts[i],
        authorId: createdUsers[i % createdUsers.length]._id,
        createdAt: new Date(Date.now() - i * 3600000),
      });
      await post.save();
    }

    res.json({ message: "Demo data seeded successfully" });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Server error" });
  }
});

// Clear all data
app.post("/api/clear", async (req, res) => {
  try {
    await User.deleteMany({});
    await Post.deleteMany({});
    await Comment.deleteMany({});
    await Reaction.deleteMany({});
    res.json({ message: "All data cleared successfully" });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Server error" });
  }
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});

// package.json
/*
{
  "name": "miniblog-backend",
  "version": "1.0.0",
  "description": "MiniBlog backend with Express, JWT and MongoDB",
  "main": "server.js",
  "scripts": {
    "start": "node server.js",
    "dev": "nodemon server.js"
  },
  "dependencies": {
    "express": "^4.18.2",
    "jsonwebtoken": "^9.0.2",
    "bcryptjs": "^2.4.3",
    "cors": "^2.8.5",
    "mongoose": "^8.0.0"
  },
  "devDependencies": {
    "nodemon": "^3.0.1"
  }
}
*/

// .env.example
/*
PORT=3001
JWT_SECRET=your-super-secret-jwt-key-change-this-in-production
MONGODB_URI=mongodb://localhost:27017/miniblog
*/
