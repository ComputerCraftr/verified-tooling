// SPDX-License-Identifier: BSD-3-Clause
// Experimental: caller supplies immutable, Git-authenticated source snapshots.
import isabelle.*
import java.nio.file.{Files, Paths, Path as JPath}
import scala.jdk.CollectionConverters.*
import scala.language.unsafeNulls

object Multi_Equivalence {
  type Token_Span = (String, Option[String], List[(String, String)])

  private def roots(path: JPath): List[Sessions.Entry] =
    Sessions.parse_root(Path.explode(path.toString)).map {
      case c: Sessions.Chapter_Def => c.copy(pos = Position.none)
      case c: Sessions.Chapter_Entry => c
      case s: Sessions.Session_Entry => s.copy(
        pos = Position.none,
        theories = s.theories.map { case (opts, entries) =>
          (opts, entries.map { case ((name, _), global) => ((name, Position.none), global) })
        },
        document_theories = s.document_theories.map { case (name, _) => (name, Position.none) })
      case _ => error("unsupported ROOT entry")
    }

  private def inventory(root: JPath): Map[String, JPath] = {
    val walk = Files.walk(root)
    try walk.iterator().asScala.map { file =>
      if (Files.isSymbolicLink(file)) error("symlink in snapshot: " + file)
      file
    }.filter(Files.isRegularFile(_)).filter { file =>
      val n = file.getFileName.toString
      n.endsWith(".thy") || n == "ROOT" || n == "ROOTS"
    }.map(file => root.relativize(file).toString -> file).toMap
    finally walk.close()
  }

  private def spans(syntax: Outer_Syntax, text: String): List[Token_Span] = {
    val parsed = syntax.parse_spans(text)
    if (parsed.flatMap(_.content).exists(_.is_error)) error("invalid theory token")
    parsed.map { span =>
      val kind = span.kind match {
        case c: Command_Span.Command_Span => ("command:" + c.name, c.keyword_kind)
        case Command_Span.Ignored_Span => ("ignored", None)
        case Command_Span.Malformed_Span => error("unresolved command span")
        case other => (other.toString, other.keyword_kind)
      }
      (kind._1, kind._2, span.content.filterNot(_.is_space).map(t => (t.kind.toString, t.source)))
    }.filterNot(_._3.isEmpty)
  }

  private def localPath(s: String): Boolean =
    s.nonEmpty && !s.startsWith("/") && !s.startsWith("~") && !s.contains("$") &&
      !s.split("/").contains("..") && !s.contains("\\")

  private def checkHeaders(inv: Map[String, JPath]): Unit = {
    for ((name, file) <- inv if name.endsWith(".thy")) {
      val base = Thy_Header.theory_name(file.getFileName.toString)
      val node = Document.Node.Name(file.toString, theory = base)
      val header = Thy_Header.read(node, Scan.char_reader(Files.readString(file)), command = false)
      if (header.imports_no_pos.exists(x => !localPath(x) || x.contains("/")))
        error("unsafe theory import: " + name)
    }
    for ((name, file) <- inv if file.getFileName.toString == "ROOT") {
      for (entry <- roots(file)) entry match {
        case s: Sessions.Session_Entry =>
          val theoryPaths = s.theories.flatMap(_._2.map(_._1._1)) ::: s.document_theories.map(_._1)
          if (!(s.path :: s.directories ::: theoryPaths).forall(localPath)) error("unsafe ROOT path: " + name)
        case _ => ()
      }
    }
    for ((name, file) <- inv if file.getFileName.toString == "ROOTS") {
      val entries = Sessions.parse_roots(Path.explode(file.toString))
      if (!entries.forall(localPath)) error("unsafe ROOTS path: " + name)
    }
  }

  private def theories(root: JPath, dirs: List[String], sessions: List[String], inv: Map[String, JPath]): Map[String, List[Token_Span]] = {
    val locations = dirs.map(d => Path.explode(root.resolve(d).toString))
    val selection = Sessions.load_structure(Options.init(), dirs = locations)
      .selection(Sessions.Selection(sessions = sessions))
    val trusted = sessions.toSet ++ Set("Pure", "HOL", "HOL-Library")
    for (session <- sessions) {
      val info = selection(session)
      if (!info.dir.file.toPath.toRealPath().startsWith(root)) error("session outside authenticated snapshot: " + session)
      if (!info.deps.forall(trusted)) error("unauthenticated session dependency: " + session)
    }
    val bases = Sessions.deps(selection).check_errors
    val all = sessions.flatMap { session =>
      val info = selection(session)
      val parent = info.parent.getOrElse(error("session parent required"))
      val background = Sessions.Background(base = bases(parent), sessions_structure = selection)
      val resources = new Resources(background, background, Logger.none)
      val deps = resources.build_dependencies(info).check_errors
      deps.theories.filter(n => selection.theory_qualifier(n) == session).map { name =>
        val path = name.path.file.toPath.toRealPath()
        if (!path.startsWith(root) || !Files.isRegularFile(path)) error("theory outside authenticated snapshot: " + path)
        val relative = root.relativize(path).toString
        if (!inv.get(relative).contains(path)) error("theory outside tracked inventory: " + relative)
        (name.theory, relative, spans(deps.get_syntax(name), Files.readString(path)))
      }
    }
    if (all.isEmpty || all.map(_._1).distinct.size != all.size || all.map(_._2).distinct.size != all.size)
      error("empty or duplicate resolved theory set")
    val expected = inv.keySet.filter(_.endsWith(".thy"))
    if (all.map(_._2).toSet != expected) error("unresolved or unselected tracked theory")
    all.map { case (name, relative, value) => (name + "\u0000" + relative, value) }.toMap
  }

  def main(args: Array[String]): Unit = {
    if (args.length != 4 && args.length != 5)
      error("usage: Multi.scala OLD_DIR NEW_DIR SESSION_DIRS SESSION_NAMES [EXPECTED_COMMAND]")
    val old = Paths.get(args(0)).toRealPath(); val next = Paths.get(args(1)).toRealPath()
    val dirs = args(2).split(",", -1).toList; val sessions = args(3).split(",", -1).toList
    if (dirs.isEmpty || sessions.isEmpty || dirs.exists(d => !localPath(d)) || sessions.exists(_.isEmpty) || sessions.distinct != sessions)
      error("invalid session selection")
    val left = inventory(old); val right = inventory(next)
    if (left.keySet != right.keySet) error("snapshot inventory changed")
    checkHeaders(left); checkHeaders(right)
    for ((name, file) <- left) {
      val target = right(name)
      if (file.getFileName.toString == "ROOT" && roots(file) != roots(target)) error("ROOT structure changed: " + name)
      if (file.getFileName.toString == "ROOTS" && Sessions.parse_roots(Path.explode(file.toString)) != Sessions.parse_roots(Path.explode(target.toString))) error("ROOTS structure changed: " + name)
    }
    val a = theories(old, dirs, sessions, left); val b = theories(next, dirs, sessions, right)
    if (args.length == 5 && !a.valuesIterator.flatten.exists(_._1 == "command:" + args(4)))
      error("expected imported command was not recognized")
    if (a.keySet != b.keySet) error("resolved theory ownership changed")
    for ((name, value) <- a) if (value != b(name)) error("theory tokens/spans changed: " + name)
    println("Matched " + a.size + " dynamically resolved theories across " + sessions.size + " sessions")
  }
}
