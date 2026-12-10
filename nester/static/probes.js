const searchInput = document.querySelector("#probe-search");
const rows = [...document.querySelectorAll("#probe-rows tr")];
const visibleCount = document.querySelector("#visible-count");
const noResults = document.querySelector("#no-results");

searchInput?.addEventListener("input", () => {
    const query = searchInput.value.trim().toLocaleLowerCase("fr");
    let visible = 0;

    for (const row of rows) {
        const matches = row.dataset.search.toLocaleLowerCase("fr").includes(query);
        row.hidden = !matches;
        visible += Number(matches);
    }

    visibleCount.textContent = visible;
    noResults.hidden = visible !== 0;
});

const dateFormatter = new Intl.DateTimeFormat("fr-FR", {
    dateStyle: "medium",
    timeStyle: "short"
});

for (const date of document.querySelectorAll(".local-date")) {
    const parsedDate = new Date(date.dateTime);
    if (!Number.isNaN(parsedDate.getTime())) {
        date.textContent = dateFormatter.format(parsedDate);
    }
}

for (const relative of document.querySelectorAll("[data-relative]")) {
    const contact = new Date(relative.dataset.relative);
    if (Number.isNaN(contact.getTime())) {
        continue;
    }

    const minutes = Math.floor((Date.now() - contact.getTime()) / 60_000);
    if (minutes < 1) {
        relative.textContent = "À l’instant";
    } else if (minutes < 60) {
        relative.textContent = `Il y a ${minutes} min`;
    } else if (minutes < 1_440) {
        relative.textContent = `Il y a ${Math.floor(minutes / 60)} h`;
    } else {
        relative.textContent = `Il y a ${Math.floor(minutes / 1_440)} j`;
    }
}

document.querySelector("#page-time").textContent = new Intl.DateTimeFormat("fr-FR", {
    timeStyle: "medium"
}).format(new Date());
