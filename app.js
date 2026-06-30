const express = require("express"),
  expSession = require("express-session"),
  app = express(),
  mongoose = require("mongoose"),
  passport = require("passport"),
  bodyParser = require("body-parser"),
  LocalStrategy = require("passport-local"),
  mongoSanitize = require("express-mongo-sanitize"),
  rateLimit = require("express-rate-limit"),
  xss = require("xss-clean"),
  helmet = require("helmet"),
  User = require("./models/user");

// Connecting database
mongoose.connect("mongodb://localhost/auth_demo");

// OWASP protection
app.use(helmet());

app.use((req, res, next) => {
  Object.defineProperty(req, "query", {
    value: { ...req.query },
    writable: true,
    configurable: true,
    enumerable: true
  });
  next();
});

app.use(mongoSanitize());
app.use(xss());
app.use(express.json({ limit: "10kb" }));

const limit = rateLimit({
  max: 100,
  windowMs: 60 * 60 * 1000,
  message: "Too many requests"
});

app.use("/login", limit);
app.use("/register", limit);

app.use(expSession({
  secret: "mysecret",
  resave: false,
  saveUninitialized: true,
  cookie: {
    httpOnly: true,
    secure: false, // use true only when deployed with HTTPS
    maxAge: 10 * 60 * 1000
  }
}));

passport.serializeUser(User.serializeUser());
passport.deserializeUser(User.deserializeUser());
passport.use(new LocalStrategy(User.authenticate()));

app.set("view engine", "ejs");

app.use(bodyParser.urlencoded({ extended: true }));
app.use(passport.initialize());
app.use(passport.session());
app.use(express.static("public"));

// Routes
app.get("/", (req, res) => {
  res.render("home");
});

app.get("/userprofile", isLoggedIn, (req, res) => {
  res.render("userprofile");
});

app.get("/login", (req, res) => {
  res.render("login");
});

app.post("/login", passport.authenticate("local", {
  successRedirect: "/userprofile",
  failureRedirect: "/login"
}));

app.get("/register", (req, res) => {
  res.render("register", { error: null });
});

app.post("/register", (req, res) => {
  const username = req.body.username || "";
  const password = req.body.password || "";
  const email = req.body.email || "";
  const phone = req.body.phone || "";

  if (username.length < 5) {
    return res.render("register", { error: "Username must be at least 5 characters long." });
  }

  if (!/^(?=.*[A-Z])(?=.*[a-z])(?=.*\d).{8,}$/.test(password)) {
    return res.render("register", {
      error: "Password must be at least 8 characters and include uppercase, lowercase, and a number."
    });
  }

  User.register(
    new User({ username: username, email: email, phone: phone }),
    password,
    function (err, user) {
      if (err) {
        console.log(err);
        return res.render("register", { error: "Registration failed. Try another username." });
      }

      passport.authenticate("local")(req, res, function () {
        res.redirect("/login");
      });
    }
  );
});

app.get("/logout", (req, res, next) => {
  req.logout(function (err) {
    if (err) return next(err);
    res.redirect("/");
  });
});

function isLoggedIn(req, res, next) {
  if (req.isAuthenticated()) {
    return next();
  }
  res.redirect("/login");
}

app.listen(process.env.PORT || 3000, function (err) {
  if (err) {
    console.log(err);
  } else {
    console.log("Server Started At Port 3000");
  }
});