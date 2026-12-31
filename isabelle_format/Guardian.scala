// SPDX-License-Identifier: BSD-3-Clause
// Isabelle2026 096842708b28. Library for the isolated verifier JVM only.
import isabelle.*
import isabelle.linter.{Lint_Store, Linter, Severity}
import scala.collection.mutable

object Guardian_Observer {
  private def mandatory(): Lint_Store.Selection = {
    require(Isabelle_System.isabelle_id() == "096842708b28")
    val selection = Lint_Store.Selection.empty.add_bundle("afp_mandatory")
    val rules = selection.get_lints
    require(selection.errors == Lint_Store.Bundle.afp_mandatory.errors &&
      selection.errors.nonEmpty && selection.warnings.isEmpty &&
      rules.map(_.name).sorted == selection.errors.toList.sorted &&
      rules.forall(_.severity == Severity.Error))
    selection
  }

  // Link and inspect the provisioned component without running a theory.
  def main(args: Array[String]): Unit = {
    require(args.toList == List("preflight"))
    println(JSON.Format(List(Isabelle_System.isabelle_id(), mandatory().errors.toList.sorted)))
  }

  // Arrays have fixed field order. Hash the UTF-8 bytes, without a trailing LF.
  def dependencies(deps: Sessions.Deps, targets: List[String]): String = {
    require(Isabelle_System.isabelle_id() == "096842708b28")
    deps.check_errors
    require(targets.nonEmpty && targets.distinct == targets)
    val structure = deps.sessions_structure
    val closure = (targets ::: structure.imports_requirements(targets)).distinct.sorted
    val graph = closure.map { name =>
      val theories = deps(name).used_theories.sortBy(_.name.theory).map { thy =>
        List(thy.name.theory, thy.imports.map(_._1.theory).sorted)
      }
      List(name, structure(name).deps.sorted, SHA256.digest(deps.sources_shasum(name)).rep, theories)
    }
    JSON.Format(List("isabelle-dependencies-v1", targets, graph))
  }

  private def digest(body: XML.Body): String =
    SHA256.digest(YXML.bytes_of_body(body, recode = Symbol.encode)).rep

  final class Target(original: Build.Context, name: String, onSetup: String => Unit) {
    private val store = original.store
    private val db = store.output_log_db(name)
    private val expected = original.deps(name).proper_session_theories.map(_.theory).sorted
    private val observed = mutable.Map.empty[String, (String, String)]
    private var started = false
    private var closed = false
    private var failed = false

    require(Isabelle_System.isabelle_id() == "096842708b28")
    require(store.private_output_dir.isDefined && !store.build_database_server &&
      !db.is_file && !original.no_build && original.build_hosts.isEmpty)
    require(expected.nonEmpty && expected.distinct == expected)

    // Outlet exceptions can be logged by Isabelle. Latch every failure.
    private def checked(action: => Unit): Unit = synchronized {
      require(!failed)
      failed = true
      require(!closed)
      action
      failed = false
    }

    private def setup(sessionName: String, session: Session): Unit = checked {
      require(!started && sessionName == name &&
        session.resources.current_background.session_name == name)
      original.session_setup(sessionName, session)
      onSetup(name)
      started = true
      session.finished_theories +=
        Session.Consumer[Session.Finished_Theory]("guardian_finished") { event =>
          checked {
            val snapshot = event.snapshot
            val theory = snapshot.node_name.theory
            val status = event.node_status
            require(expected.contains(theory) && !observed.contains(theory))
            require(status.ok && !status.canceled && !status.suppressed &&
              status.unprocessed == 0 && status.running == 0 && status.completed)
            observed(theory) = (digest(snapshot.xml_markup()), digest(snapshot.messages.map(_._1)))
          }
        }
    }

    val context: Build.Context = original.copy(session_setup = setup)

    def finish(results: Build.Results): String = synchronized {
      require(!closed)
      closed = true
      require(!failed && started && observed.keys.toList.sorted == expected)
      require((results.store eq store) && (results.deps eq context.deps) &&
        results.ok && results(name).ok && db.is_file &&
        Store.read_build_uuid(db, name) == context.build_uuid)
      val selection = mandatory()
      var findingsCount = 0
      val rows = using(Export.open_session_context0(store, name)) { session =>
        expected.map { theory =>
          val current = session.theory(theory)
          val (markup, messages) = observed(theory)
          require(SHA256.digest(current(Export.MARKUP).bytes).rep == markup &&
            SHA256.digest(current(Export.MESSAGES).bytes).rep == messages)
          val snapshot = Linter.read_theory(current).getOrElse(error("missing theory " + theory))
          require(snapshot.node_name.theory == theory && snapshot.snippet_commands.length > 1)
          val report = Linter.lint_snapshot(snapshot, selection)
          require(report.name.theory == theory)
          findingsCount += report.results.length
          val findings = report.results.map { result =>
            List(result.lint_name, result.severity.toString, result.range.start, result.range.stop)
          }
          List(theory, markup, messages, findings)
        }
      }
      JSON.Format(List("isabelle-target-v1", name, context.build_uuid, results(name).rc,
        selection.errors.toList.sorted, if (findingsCount == 0) 0 else 1, findingsCount, rows))
    }
  }
}
